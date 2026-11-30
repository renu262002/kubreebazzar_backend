
require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const path = require("path");
const cors = require("cors");
const fs = require("fs");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const cloudinary = require("cloudinary").v2;

const app = express();
const port = Number(process.env.PORT) || 4000;

// ==========================================
// CLOUDINARY CONFIGURATION
// ==========================================

cloudinary.config({
    cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
    api_key: process.env.CLOUDINARY_API_KEY,
    api_secret: process.env.CLOUDINARY_API_SECRET,
    secure: true
});

// ==========================================
// CORS CONFIGURATION
// ==========================================

app.use(cors({
    origin: [
        "http://localhost:3000",
        "http://localhost:3001",
        "http://localhost:5173",
        "https://kubreebazzar.com",
        "https://www.kubreebazzar.com",
        "https://kubreebazzar-frontend.vercel.app"
    ],
    methods: [
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "OPTIONS"
    ],
    allowedHeaders: [
        "Content-Type",
        "Authorization"
    ],
    credentials: true
}));

app.use(express.json({
    limit: "2mb"
}));

app.use(express.urlencoded({
    extended: true
}));

// ==========================================
// ASYNC ERROR HANDLER
// ==========================================

const asyncHandler = (fn) => {
    return (req, res, next) => {
        Promise.resolve(fn(req, res, next))
            .catch(next);
    };
};

// ==========================================
// COMMON ERROR RESPONSE
// ==========================================

const fail = (res, status, message) => {
    return res.status(status).json({
        success: false,
        message
    });
};

// ==========================================
// API TEST
// ==========================================

app.get("/", (req, res) => {
    res.send("KubreeBazzar Backend is Running");
});

// ==========================================
// JSON BODY VALIDATION
// ==========================================

const requireJsonBody = (req, res, next) => {

    if (!req.is("application/json")) {
        return fail(
            res,
            415,
            "Content-Type must be application/json"
        );
    }

    if (
        !req.body ||
        typeof req.body !== "object" ||
        Array.isArray(req.body) ||
        Object.keys(req.body).length === 0
    ) {
        return fail(
            res,
            400,
            "JSON request body is required"
        );
    }

    next();
};

// ==========================================
// USER SCHEMA
// ==========================================

const userSchema = new mongoose.Schema({

    name: {
        type: String,
        required: true,
        trim: true
    },

    email: {
        type: String,
        required: true,
        unique: true,
        lowercase: true,
        trim: true
    },

    password: {
        type: String,
        required: true,
        select: false
    },

    phone: {
        type: String,
        default: ""
    },

    role: {
        type: String,
        enum: ["customer", "admin"],
        default: "customer"
    }

}, {
    timestamps: true
});

const Users = mongoose.model(
    "Users",
    userSchema
);

// ==========================================
// PRODUCT SCHEMA
// ==========================================

const productSchema = new mongoose.Schema({

    id: {
        type: Number,
        required: true,
        unique: true
    },

    name: {
        type: String,
        required: true,
        trim: true
    },

    image: {
        type: String,
        required: true
    },

    images: {
        type: [String],
        default: []
    },

    category: {
        type: String,
        required: true
    },

    subcategory: {
        type: String,
        default: ""
    },

    productType: {
        type: String,
        default: ""
    },

    brand: {
        type: String,
        default: ""
    },

    new_price: {
        type: Number,
        required: true,
        min: 0
    },

    old_price: {
        type: Number,
        required: true,
        min: 0
    },

    description: {
        type: String,
        default: ""
    },

    edition: {
        type: String,
        default: "Standard Edition"
    },

    stock: {
        type: Number,
        default: 0,
        min: 0,
        validate: Number.isInteger
    },

    sizes: {
        type: [String],
        default: []
    },

    colors: {
        type: [String],
        default: []
    },

    rating: {
        type: Number,
        default: null,
        min: 0,
        max: 5
    },

    features: {
        type: [String],
        default: []
    },

    available: {
        type: Boolean,
        default: true
    }

}, {
    timestamps: true
});

const Product = mongoose.model(
    "Product",
    productSchema
);

// ==========================================
// PRODUCT COUNTER
// ==========================================

const counterSchema = new mongoose.Schema({

    _id: String,

    sequence: {
        type: Number,
        required: true
    }

});

const Counter = mongoose.model(
    "Counter",
    counterSchema
);

// ==========================================
// GENERATE PRODUCT ID
// ==========================================

const generateProductId = async () => {

    const counter = await Counter.findByIdAndUpdate(

        "productId",

        {
            $inc: {
                sequence: 1
            }
        },

        {
            new: true,
            upsert: true
        }

    );

    return counter.sequence;

};

// ==========================================
// JWT TOKEN
// ==========================================

const generateToken = (user) => {

    return jwt.sign(

        {
            id: user._id.toString(),
            role: user.role
        },

        process.env.JWT_SECRET,

        {
            expiresIn: "24h",
            algorithm: "HS256"
        }

    );

};

// ==========================================
// SAFE USER RESPONSE
// ==========================================

const getSafeUser = (user) => ({

    id: user._id,
    name: user.name,
    email: user.email,
    phone: user.phone,
    role: user.role

});

// ==========================================
// CREATE INITIAL ADMIN ACCOUNT
// ==========================================

const createAdmin = async () => {

    const email = process.env.ADMIN_EMAIL;
    const password = process.env.ADMIN_PASSWORD;

    if (!email) {
        console.log("Admin email not configured");
        return;
    }

    const normalizedEmail = email.trim().toLowerCase();

    const existingAdmin = await Users.findOne({
        email: normalizedEmail
    });

    if (existingAdmin) {

        if (existingAdmin.role !== "admin") {
            throw new Error(
                "Admin email already belongs to a customer"
            );
        }

        console.log("Admin account already exists");
        return;
    }

    if (
        !password ||
        password.length < 12 ||
        Buffer.byteLength(password, "utf8") > 72
    ) {
        throw new Error(
            "Admin password must contain at least 12 characters and at most 72 bytes"
        );
    }

    const hashedPassword = await bcrypt.hash(
        password,
        12
    );

    try {

        await Users.create({

            name: "KubreeBazzar Admin",
            email: normalizedEmail,
            password: hashedPassword,
            role: "admin"

        });

        console.log(
            "Admin Account Created Successfully"
        );

    } catch (error) {

        if (error.code !== 11000) {
            throw error;
        }

        const admin = await Users.findOne({
            email: normalizedEmail,
            role: "admin"
        });

        if (!admin) throw error;

    }

};

// ==========================================
// DATABASE CONNECTION
// VERCEL COMPATIBLE
// ==========================================

let initializationPromise = null;

const initializeDatabase = async () => {

    if (
        initializationPromise &&
        mongoose.connection.readyState === 0
    ) {
        initializationPromise = null;
    }

    if (!initializationPromise) {

        initializationPromise = (async () => {

            if (!process.env.MONGO_URI) {
                throw new Error(
                    "MONGO_URI is missing"
                );
            }

            if (
                !process.env.JWT_SECRET ||
                process.env.JWT_SECRET.length < 32
            ) {
                throw new Error(
                    "JWT_SECRET must contain at least 32 characters"
                );
            }

            await mongoose.connect(
                process.env.MONGO_URI,
                {
                    serverSelectionTimeoutMS: 10000,
                    maxPoolSize: 10
                }
            );

            console.log(
                "MongoDB Connected Successfully"
            );

            await Users.init();
            await Product.init();
            await Counter.init();

            const highestProduct =
                await Product.findOne()
                    .sort({ id: -1 })
                    .select("id");

            await Counter.updateOne(

                {
                    _id: "productId"
                },

                {
                    $max: {
                        sequence: Math.max(
                            1000,
                            highestProduct?.id || 0
                        )
                    }
                },

                {
                    upsert: true
                }

            );

            await createAdmin();

        })().catch(error => {

            initializationPromise = null;
            throw error;

        });

    }

    return initializationPromise;

};

// ==========================================
// EXISTING LOCAL IMAGE DIRECTORY
// ==========================================

const uploadPath = path.join(
    __dirname,
    "upload",
    "images"
);

// Retain support for existing local images.

app.use(
    "/images",
    express.static(uploadPath, {

        setHeaders: (res) => {

            res.setHeader(
                "X-Content-Type-Options",
                "nosniff"
            );

        }

    })
);

// ==========================================
// DATABASE MIDDLEWARE
// ==========================================

app.use(async (req, res, next) => {

    try {

        await initializeDatabase();

        next();

    } catch (error) {

        console.error(
            "DATABASE CONNECTION ERROR:",
            error.name,
            error.code || ""
        );

        return fail(
            res,
            503,
            "Database connection unavailable"
        );

    }

});

// ==========================================
// HEALTH CHECK
// ==========================================

app.get("/api/health", (req, res) => {

    res.status(200).json({

        success: true,

        database:
            mongoose.connection.readyState === 1
                ? "Connected"
                : "Disconnected",

        cloudinaryConfigured: Boolean(
            process.env.CLOUDINARY_CLOUD_NAME &&
            process.env.CLOUDINARY_API_KEY &&
            process.env.CLOUDINARY_API_SECRET
        )

    });

});

// ==========================================
// USER AUTHENTICATION
// ==========================================

const authenticateUser = asyncHandler(
    async (req, res, next) => {

        const authorization =
            req.headers.authorization;

        if (
            !authorization ||
            !authorization.startsWith("Bearer ")
        ) {
            return fail(
                res,
                401,
                "Access token required"
            );
        }

        const token = authorization.slice(7).trim();

        let decoded;

        try {

            decoded = jwt.verify(

                token,

                process.env.JWT_SECRET,

                {
                    algorithms: ["HS256"]
                }

            );

        } catch {

            return fail(
                res,
                401,
                "Invalid or expired token"
            );

        }

        if (!mongoose.isValidObjectId(decoded.id)) {

            return fail(
                res,
                401,
                "Invalid token"
            );

        }

        const user = await Users.findById(
            decoded.id
        );

        if (!user) {

            return fail(
                res,
                401,
                "User not found"
            );

        }

        req.user = user;

        next();

    }
);

// ==========================================
// ADMIN AUTHORIZATION
// ==========================================

const adminOnly = (req, res, next) => {

    if (
        !req.user ||
        req.user.role !== "admin"
    ) {

        return fail(
            res,
            403,
            "Admin access only"
        );

    }

    next();

};

// ==========================================
// MULTER MEMORY STORAGE
// ==========================================

const upload = multer({

    storage: multer.memoryStorage(),

    limits: {
        fileSize: 4 * 1024 * 1024,
        files: 1
    },

    fileFilter: (req, file, cb) => {

        const allowedTypes = [

            "image/jpeg",
            "image/png",
            "image/webp"

        ];

        const allowedExtensions = [

            ".jpg",
            ".jpeg",
            ".png",
            ".webp"

        ];

        const extension = path.extname(
            file.originalname
        ).toLowerCase();

        if (

            allowedTypes.includes(file.mimetype) &&
            allowedExtensions.includes(extension)

        ) {

            return cb(null, true);

        }

        const error = new Error(
            "Only JPG, PNG and WEBP images are allowed"
        );

        error.status = 400;

        cb(error);

    }

});

// ==========================================
// CLOUDINARY IMAGE UPLOAD
// ==========================================

app.post(

    "/upload",

    authenticateUser,

    adminOnly,

    upload.single("product"),

    asyncHandler(async (req, res) => {

        if (!req.file) {

            return fail(
                res,
                400,
                "Please select an image"
            );

        }

        if (
            !process.env.CLOUDINARY_CLOUD_NAME ||
            !process.env.CLOUDINARY_API_KEY ||
            !process.env.CLOUDINARY_API_SECRET
        ) {

            return fail(
                res,
                503,
                "Image storage is not configured"
            );

        }

        const publicId =
            `kubreebazzar/products/product_${Date.now()}_${crypto.randomUUID()}`;

        const result = await new Promise(
            (resolve, reject) => {

                cloudinary.uploader.upload_stream(

                    {
                        public_id: publicId,
                        resource_type: "image",
                        allowed_formats: [
                            "jpg",
                            "jpeg",
                            "png",
                            "webp"
                        ]
                    },

                    (error, result) => {

                        if (error) {
                            reject(error);
                        } else {
                            resolve(result);
                        }

                    }

                ).end(req.file.buffer);

            }
        );

        res.status(200).json({

            success: true,

            message: "Image Uploaded Successfully",

            image_url: result.secure_url

        });

    })

);

// ==========================================
// CUSTOMER SIGNUP
// ==========================================

app.post(

    ["/signup", "/api/auth/signup"],

    requireJsonBody,

    asyncHandler(async (req, res) => {

        const {
            name,
            email,
            password,
            phone
        } = req.body;

        if (

            typeof name !== "string" ||
            typeof email !== "string" ||
            typeof password !== "string" ||
            !name.trim() ||
            !email.trim() ||
            !password

        ) {

            return fail(
                res,
                400,
                "Name, email and password are required"
            );

        }

        const normalizedEmail =
            email.trim().toLowerCase();

        if (
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/
                .test(normalizedEmail)
        ) {

            return fail(
                res,
                400,
                "Enter a valid email address"
            );

        }

        if (

            password.length < 8 ||
            Buffer.byteLength(password, "utf8") > 72

        ) {

            return fail(
                res,
                400,
                "Password must contain at least 8 characters and at most 72 bytes"
            );

        }

        const existingUser = await Users.findOne({

            email: normalizedEmail

        });

        if (existingUser) {

            return fail(
                res,
                409,
                "Email already registered"
            );

        }

        const hashedPassword = await bcrypt.hash(
            password,
            12
        );

        const user = await Users.create({

            name: name.trim(),

            email: normalizedEmail,

            password: hashedPassword,

            phone:
                typeof phone === "string"
                    ? phone.trim()
                    : "",

            role: "customer"

        });

        res.status(201).json({

            success: true,

            message: "Account Created Successfully",

            token: generateToken(user),

            user: getSafeUser(user)

        });

    })

);

// ==========================================
// COMMON LOGIN FUNCTION
// ==========================================

const loginUser = (requiredRole) => {

    return asyncHandler(async (req, res) => {

        const { email, password } = req.body;

        if (

            typeof email !== "string" ||
            typeof password !== "string" ||
            !email.trim() ||
            !password ||
            Buffer.byteLength(password, "utf8") > 72

        ) {

            return fail(
                res,
                400,
                "Valid email and password are required"
            );

        }

        const user = await Users.findOne({

            email: email.trim().toLowerCase(),

            role: requiredRole

        }).select("+password");

        if (!user) {

            return fail(
                res,
                401,
                "Invalid email or password"
            );

        }

        const validPassword = await bcrypt.compare(

            password,

            user.password

        );

        if (!validPassword) {

            return fail(
                res,
                401,
                "Invalid email or password"
            );

        }

        res.status(200).json({

            success: true,

            message:
                requiredRole === "admin"
                    ? "Admin Login Successful"
                    : "Login Successful",

            token: generateToken(user),

            user: getSafeUser(user)

        });

    });

};

// ==========================================
// CUSTOMER LOGIN
// ==========================================

app.post(

    ["/login", "/api/auth/login"],

    requireJsonBody,

    loginUser("customer")

);

// ==========================================
// ADMIN LOGIN
// ==========================================

app.post(

    "/admin/login",

    requireJsonBody,

    loginUser("admin")

);

// ==========================================
// CURRENT LOGGED-IN USER
// ==========================================

app.get(

    "/api/auth/me",

    authenticateUser,

    (req, res) => {

        res.status(200).json({

            success: true,

            user: getSafeUser(req.user)

        });

    }

);

// ==========================================
// ALLOWED PRODUCT FIELDS
// ==========================================

const productFields = [

    "name",
    "image",
    "images",
    "category",
    "subcategory",
    "productType",
    "brand",
    "new_price",
    "old_price",
    "description",
    "edition",
    "stock",
    "sizes",
    "colors",
    "features",
    "available"

];

const getProductData = (body = {}) => {

    const data = {};

    for (const field of productFields) {

        if (

            Object.prototype.hasOwnProperty.call(
                body,
                field
            )

        ) {

            data[field] = body[field];

        }

    }

    return data;

};

// ==========================================
// ADD PRODUCT
// ==========================================

app.post(

    "/addproduct",

    authenticateUser,

    adminOnly,

    requireJsonBody,

    asyncHandler(async (req, res) => {

        const data = getProductData(req.body);

        const {
            name,
            image,
            category,
            new_price,
            old_price
        } = data;

        if (

            typeof name !== "string" ||
            !name.trim() ||
            typeof image !== "string" ||
            !image.trim() ||
            typeof category !== "string" ||
            !category.trim() ||
            new_price === undefined ||
            old_price === undefined

        ) {

            return fail(
                res,
                400,
                "Name, image, category and prices are required"
            );

        }

        const productId = await generateProductId();

        const product = await Product.create({

            ...data,

            id: productId

        });

        res.status(201).json({

            success: true,

            message: "Product Added Successfully",

            product

        });

    })

);

// ==========================================
// VALIDATE CLOUDINARY IMAGE
// ==========================================

const isCloudinaryImage = (value) => {

    try {

        const url = new URL(value);

        return (

            url.protocol === "https:" &&

            url.hostname === "res.cloudinary.com" &&

            url.pathname.startsWith(
                `/${process.env.CLOUDINARY_CLOUD_NAME}/image/upload/`
            ) &&

            /\.(jpg|jpeg|png|webp)$/i.test(
                url.pathname
            )

        );

    } catch {

        return false;

    }

};

// ==========================================
// IMPORT EXISTING PRODUCT
// PRESERVE ORIGINAL PRODUCT ID
// ==========================================

app.post(

    "/admin/importproduct",

    authenticateUser,

    adminOnly,

    requireJsonBody,

    asyncHandler(async (req, res) => {

        if (
            process.env.ENABLE_PRODUCT_IMPORT !== "true"
        ) {

            return fail(
                res,
                403,
                "Product import is disabled"
            );

        }

        const id = req.body.id;

        if (

            !Number.isSafeInteger(id) ||
            id <= 0 ||
            id >= Number.MAX_SAFE_INTEGER

        ) {

            return fail(
                res,
                400,
                "Invalid product ID"
            );

        }

        const data = getProductData(req.body);

        const existingProduct =
            await Product.findOne({ id });

        if (existingProduct) {

            return fail(
                res,
                409,
                "Product ID already exists"
            );

        }

        if (

            typeof data.name !== "string" ||
            !data.name.trim() ||

            typeof data.category !== "string" ||
            !data.category.trim() ||

            typeof data.image !== "string" ||
            !data.image.trim() ||

            typeof data.new_price !== "number" ||
            !Number.isFinite(data.new_price) ||
            data.new_price < 0 ||

            typeof data.old_price !== "number" ||
            !Number.isFinite(data.old_price) ||
            data.old_price < 0

        ) {

            return fail(
                res,
                400,
                "Valid name, category, image and prices are required"
            );

        }

        let validImage = isCloudinaryImage(data.image);

        // Allow original local images during local import.

        if (!validImage && !process.env.VERCEL) {

            const baseUrl = (

                process.env.PUBLIC_BASE_URL ||
                `http://localhost:${port}`

            ).replace(/\/$/, "");

            const prefix = `${baseUrl}/images/`;

            const filename =
                data.image.startsWith(prefix)
                    ? data.image.slice(prefix.length)
                    : "";

            validImage =

                /^product_[a-zA-Z0-9_-]+\.(jpg|jpeg|png|webp)$/i
                    .test(filename) &&

                fs.existsSync(
                    path.join(uploadPath, filename)
                );

        }

        if (!validImage) {

            return fail(
                res,
                400,
                "Upload a valid product image first"
            );

        }

        const product = new Product({

            ...data,

            id

        });

        await product.validate();

        await Counter.updateOne(

            {
                _id: "productId"
            },

            {
                $max: {
                    sequence: Math.max(1000, id)
                }
            },

            {
                upsert: true
            }

        );

        await product.save();

        res.status(201).json({

            success: true,

            message: "Product Imported Successfully",

            product

        });

    })

);

// ==========================================
// UPDATE PRODUCT
// ==========================================

app.put(

    "/updateproduct/:id",

    authenticateUser,

    adminOnly,

    requireJsonBody,

    asyncHandler(async (req, res) => {

        const id = Number(req.params.id);

        if (

            !Number.isSafeInteger(id) ||
            id <= 0

        ) {

            return fail(
                res,
                400,
                "Valid product ID required"
            );

        }

        const data = getProductData(req.body);

        if (!Object.keys(data).length) {

            return fail(
                res,
                400,
                "No valid product fields provided"
            );

        }

        const product = await Product.findOneAndUpdate(

            { id },

            {
                $set: data
            },

            {
                new: true,
                runValidators: true
            }

        );

        if (!product) {

            return fail(
                res,
                404,
                "Product Not Found"
            );

        }

        res.status(200).json({

            success: true,

            message: "Product Updated Successfully",

            product

        });

    })

);

// ==========================================
// REMOVE PRODUCT
// ==========================================

app.post(

    "/removeproduct",

    authenticateUser,

    adminOnly,

    requireJsonBody,

    asyncHandler(async (req, res) => {

        const id = Number(req.body.id);

        if (

            !Number.isSafeInteger(id) ||
            id <= 0

        ) {

            return fail(
                res,
                400,
                "Valid product ID required"
            );

        }

        const product =
            await Product.findOneAndDelete({ id });

        if (!product) {

            return fail(
                res,
                404,
                "Product Not Found"
            );

        }

        res.status(200).json({

            success: true,

            message: "Product Removed Successfully",

            id: product.id

        });

    })

);


// ==========================================
// WISHLIST SCHEMA
// ==========================================

const wishlistSchema = new mongoose.Schema({

    userId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: "Users",
        required: true,
        unique: true
    },

    products: {
        type: [Number],
        default: []
    }

}, {
    timestamps: true
});

const Wishlist = mongoose.model(
    "Wishlist",
    wishlistSchema
);

// ==========================================
// CUSTOMER ONLY MIDDLEWARE
// ==========================================

const wishlistCustomerOnly = (req, res, next) => {

    if (req.user?.role !== "customer") {

        return res.status(403).json({
            success: false,
            message: "Customer access only"
        });

    }

    next();
};

// ==========================================
// GET CUSTOMER WISHLIST
// ==========================================

app.get(

    "/api/wishlist",

    authenticateUser,

    wishlistCustomerOnly,

    asyncHandler(async (req, res) => {

        const wishlist = await Wishlist.findOne({
            userId: req.user._id
        });

        const productIds = wishlist?.products || [];

        const products = await Product.find({

            id: {
                $in: productIds
            },

            available: true

        });

        res.status(200).json({

            success: true,

            productIds,

            products

        });

    })

);

// ==========================================
// ADD PRODUCT TO WISHLIST
// ==========================================

app.post(

    "/api/wishlist",

    authenticateUser,

    wishlistCustomerOnly,

    requireJsonBody,

    asyncHandler(async (req, res) => {

        const productId = Number(req.body.productId);

        if (
            !Number.isSafeInteger(productId) ||
            productId <= 0
        ) {

            return res.status(400).json({
                success: false,
                message: "Invalid product ID"
            });

        }

        const product = await Product.findOne({

            id: productId,

            available: true

        });

        if (!product) {

            return res.status(404).json({
                success: false,
                message: "Product not found"
            });

        }

        await Wishlist.init();

        const wishlist = await Wishlist.findOneAndUpdate(

            {
                userId: req.user._id
            },

            {
                $addToSet: {
                    products: productId
                }
            },

            {
                upsert: true,
                new: true
            }

        );

        res.status(200).json({

            success: true,

            message: "Product added to wishlist",

            productIds: wishlist.products

        });

    })

);

// ==========================================
// REMOVE PRODUCT FROM WISHLIST
// ==========================================

app.delete(

    "/api/wishlist/:productId",

    authenticateUser,

    wishlistCustomerOnly,

    asyncHandler(async (req, res) => {

        const productId = Number(req.params.productId);

        if (
            !Number.isSafeInteger(productId) ||
            productId <= 0
        ) {

            return res.status(400).json({
                success: false,
                message: "Invalid product ID"
            });

        }

        const wishlist = await Wishlist.findOneAndUpdate(

            {
                userId: req.user._id
            },

            {
                $pull: {
                    products: productId
                }
            },

            {
                new: true
            }

        );

        res.status(200).json({

            success: true,

            message: "Product removed from wishlist",

            productIds: wishlist?.products || []

        });

    })

);


// ==========================================
// CUSTOMER CART - MONGODB
// CROSS DEVICE SYNCHRONIZATION
// ==========================================

const cartItemSchema = new mongoose.Schema({

    userId: {

        type: mongoose.Schema.Types.ObjectId,

        ref: "Users",

        required: true

    },

    productId: {

        type: Number,

        required: true,

        validate: Number.isSafeInteger,

        min: 1

    },

    quantity: {

        type: Number,

        required: true,

        validate: Number.isSafeInteger,

        min: 1

    }

}, {

    timestamps: true

});

// ==========================================
// PREVENT DUPLICATE CUSTOMER CART PRODUCTS
// ==========================================

cartItemSchema.index({

    userId: 1,

    productId: 1

}, {

    unique: true

});

const CartItem = mongoose.model(
    "CartItem",
    cartItemSchema
);

// ==========================================
// VALIDATE CART VALUES
// ==========================================

const validCartInteger = (value) => {

    return Number.isSafeInteger(value) &&
        value > 0;

};

// ==========================================
// CART ERROR HANDLER
// ==========================================

const cartError = (status, message) => {

    const error = new Error(message);

    error.status = status;

    return error;

};

// ==========================================
// READ CUSTOMER CART FROM MONGODB
// ==========================================

const readCustomerCart = async (userId) => {

    const rows = await CartItem.find({

        userId

    }).sort({

        createdAt: 1,

        _id: 1

    }).lean();

    const productIds = rows.map(
        row => row.productId
    );

    const products = await Product.find({

        id: {
            $in: productIds
        }

    }).lean();

    const byId = new Map(

        products.map(product => [

            product.id,

            product

        ])

    );

    return rows.map(row => {

        const product = byId.get(
            row.productId
        );

        return {

            id: row.productId,

            productId: row.productId,

            quantity: row.quantity,

            name:
                product?.name ||
                "Product no longer available",

            image:
                product?.image || "",

            category:
                product?.category || "",

            subcategory:
                product?.subcategory || "",

            price:
                product?.new_price ?? 0,

            new_price:
                product?.new_price ?? 0,

            old_price:
                product?.old_price ?? 0,

            stock:
                product?.stock ?? 0,

            available: Boolean(

                product &&
                product.available === true

            ),

            productExists: Boolean(product)

        };

    });

};

// ==========================================
// SEND UPDATED CUSTOMER CART
// ==========================================

const sendCustomerCart = async (
    req,
    res,
    message
) => {

    const items = await readCustomerCart(
        req.user._id
    );

    const totalQuantity = items.reduce(

        (sum, item) =>
            sum + item.quantity,

        0

    );

    const subtotal = items.reduce(

        (sum, item) =>

            sum + (

                item.available

                    ? item.price * item.quantity

                    : 0

            ),

        0

    );

    res.set(
        "Cache-Control",
        "private, no-store"
    );

    return res.status(200).json({

        success: true,

        message,

        items,

        totalQuantity,

        subtotal

    });

};

// ==========================================
// UPDATE CART WITH STOCK VALIDATION
// SUPPORT MULTIPLE DEVICES
// ==========================================

const changeCustomerCart = async (

    userId,

    productId,

    mode,

    amount

) => {

    await CartItem.init();

    for (let attempt = 0; attempt < 8; attempt++) {

        const current = await CartItem.findOne({

            userId,

            productId

        }).lean();

        if (mode !== "add" && !current) {

            throw cartError(

                404,

                "Product not found in cart"

            );

        }

        const previous = current?.quantity || 0;

        const next = mode === "set"

            ? amount

            : previous + amount;

        if (!validCartInteger(next)) {

            throw cartError(

                400,

                "Quantity must be a positive integer"

            );

        }

        // CHECK CURRENT DATABASE STOCK

        if (next > previous) {

            const product = await Product.findOne({

                id: productId,

                available: true

            }).select("stock").lean();

            if (!product) {

                throw cartError(

                    404,

                    "Product not available"

                );

            }

            if (next > product.stock) {

                throw cartError(

                    409,

                    "Maximum available quantity reached"

                );

            }

        }

        // ADD NEW CART PRODUCT

        if (!current) {

            try {

                await CartItem.create({

                    userId,

                    productId,

                    quantity: next

                });

                return;

            } catch (error) {

                if (error.code === 11000) {

                    continue;

                }

                throw error;

            }

        }

        // UPDATE EXISTING CART PRODUCT

        const result = await CartItem.updateOne(

            {

                _id: current._id,

                userId,

                quantity: previous

            },

            {

                $set: {

                    quantity: next

                }

            },

            {

                runValidators: true

            }

        );

        if (result.matchedCount) {

            return;

        }

    }

    throw cartError(

        409,

        "Cart changed on another device. Please try again."

    );

};

// ==========================================
// GET CUSTOMER CART
// ==========================================

app.get(

    "/api/cart",

    authenticateUser,

    wishlistCustomerOnly,

    asyncHandler(async (req, res) => {

        return sendCustomerCart(

            req,

            res,

            "Cart loaded successfully"

        );

    })

);

// ==========================================
// ADD PRODUCT TO CUSTOMER CART
// ==========================================

app.post(

    "/api/cart",

    authenticateUser,

    wishlistCustomerOnly,

    requireJsonBody,

    asyncHandler(async (req, res) => {

        const {

            productId,

            quantity = 1

        } = req.body;

        if (

            !validCartInteger(productId) ||

            !validCartInteger(quantity)

        ) {

            return fail(

                res,

                400,

                "Valid product ID and quantity required"

            );

        }

        await changeCustomerCart(

            req.user._id,

            productId,

            "add",

            quantity

        );

        return sendCustomerCart(

            req,

            res,

            "Product added to cart"

        );

    })

);

// ==========================================
// UPDATE CART PRODUCT QUANTITY
// ==========================================

app.patch(

    "/api/cart/:productId",

    authenticateUser,

    wishlistCustomerOnly,

    requireJsonBody,

    asyncHandler(async (req, res) => {

        const productId = Number(
            req.params.productId
        );

        const {

            quantity,

            delta

        } = req.body;

        if (!validCartInteger(productId)) {

            return fail(

                res,

                400,

                "Invalid product ID"

            );

        }

        const hasQuantity =
            quantity !== undefined;

        const hasDelta =
            delta !== undefined;

        if (

            hasQuantity === hasDelta ||

            (

                hasQuantity &&

                !validCartInteger(quantity)

            ) ||

            (

                hasDelta &&

                (

                    !Number.isSafeInteger(delta) ||

                    delta === 0

                )

            )

        ) {

            return fail(

                res,

                400,

                "Provide a valid quantity or non-zero delta"

            );

        }

        await changeCustomerCart(

            req.user._id,

            productId,

            hasQuantity ? "set" : "delta",

            hasQuantity ? quantity : delta

        );

        return sendCustomerCart(

            req,

            res,

            "Cart quantity updated"

        );

    })

);

// ==========================================
// REMOVE PRODUCT FROM CUSTOMER CART
// ==========================================

app.delete(

    "/api/cart/:productId",

    authenticateUser,

    wishlistCustomerOnly,

    asyncHandler(async (req, res) => {

        const productId = Number(
            req.params.productId
        );

        if (!validCartInteger(productId)) {

            return fail(

                res,

                400,

                "Invalid product ID"

            );

        }

        await CartItem.deleteOne({

            userId: req.user._id,

            productId

        });

        return sendCustomerCart(

            req,

            res,

            "Product removed from cart"

        );

    })

);

// ==========================================
// CLEAR CUSTOMER CART
// ==========================================

app.delete(

    "/api/cart",

    authenticateUser,

    wishlistCustomerOnly,

    asyncHandler(async (req, res) => {

        await CartItem.deleteMany({

            userId: req.user._id

        });

        return sendCustomerCart(

            req,

            res,

            "Cart cleared successfully"

        );

    })

);

// ==========================================
// BULK STOCK UPDATE
// ==========================================

app.put(

    "/admin/bulkstock",

    authenticateUser,

    adminOnly,

    requireJsonBody,

    asyncHandler(async (req, res) => {

        const {

            stock,
            category,
            productIds,
            onlyOutOfStock

        } = req.body;

        if (

            !Number.isSafeInteger(stock) ||
            stock < 0

        ) {

            return fail(
                res,
                400,
                "Enter a valid stock quantity"
            );

        }

        if (

            typeof category !== "string" ||
            !category.trim()

        ) {

            return fail(
                res,
                400,
                "Select a valid category"
            );

        }

        const filter = {};

        if (category !== "all") {

            filter.category = category.trim();

        }

        if (productIds !== undefined) {

            if (

                !Array.isArray(productIds) ||
                productIds.length === 0 ||

                productIds.some(
                    id =>
                        !Number.isSafeInteger(id) ||
                        id <= 0
                )

            ) {

                return fail(
                    res,
                    400,
                    "Select valid products"
                );

            }

            filter.id = {

                $in: [...new Set(productIds)]

            };

        }

        if (onlyOutOfStock === true) {

            filter.stock = {

                $lte: 0

            };

        }

        const result = await Product.updateMany(

            filter,

            {
                $set: {
                    stock
                }
            },

            {
                runValidators: true
            }

        );

        res.status(200).json({

            success: true,

            message: "Stock Updated Successfully",

            matchedCount: result.matchedCount,

            modifiedCount: result.modifiedCount,

            stock

        });

    })

);

// ==========================================
// GET ALL AVAILABLE PRODUCTS
// ==========================================

app.get(

    "/allproducts",

    asyncHandler(async (req, res) => {

        const products = await Product.find({

            available: true

        }).sort({

            createdAt: -1

        });

        res.status(200).json(products);

    })

);

// ==========================================
// GET SINGLE PRODUCT
// ==========================================

app.get(

    "/product/:id",

    asyncHandler(async (req, res) => {

        const id = Number(req.params.id);

        if (

            !Number.isSafeInteger(id) ||
            id <= 0

        ) {

            return fail(
                res,
                400,
                "Invalid Product ID"
            );

        }

        const product = await Product.findOne({

            id,

            available: true

        });

        if (!product) {

            return fail(
                res,
                404,
                "Product Not Found"
            );

        }

        res.status(200).json({

            success: true,

            product

        });

    })

);

// ==========================================
// ADMIN ALL PRODUCTS
// ==========================================

app.get(

    "/admin/products",

    authenticateUser,

    adminOnly,

    asyncHandler(async (req, res) => {

        const products = await Product.find()

            .sort({
                createdAt: -1
            });

        res.status(200).json(products);

    })

);

// ==========================================
// ADMIN ALL CUSTOMERS
// ==========================================

app.get(

    "/admin/users",

    authenticateUser,

    adminOnly,

    asyncHandler(async (req, res) => {

        const users = await Users.find({

            role: "customer"

        })

            .select("-password")

            .sort({
                createdAt: -1
            });

        res.status(200).json({

            success: true,

            totalUsers: users.length,

            users

        });

    })

);

// ==========================================
// ADMIN DASHBOARD
// ==========================================

app.get(

    "/admin/dashboard",

    authenticateUser,

    adminOnly,

    asyncHandler(async (req, res) => {

        const [

            totalProducts,
            totalCustomers,
            outOfStock,
            availableProducts

        ] = await Promise.all([

            Product.countDocuments(),

            Users.countDocuments({
                role: "customer"
            }),

            Product.countDocuments({
                stock: 0
            }),

            Product.countDocuments({
                available: true
            })

        ]);

        res.status(200).json({

            success: true,

            totalProducts,

            totalCustomers,

            outOfStock,

            availableProducts

        });

    })

);

// ==========================================
// MIGRATE OLD LOCALHOST IMAGES
// RUN LOCALLY ONLY
// ==========================================

async function migrateLegacyImages() {

    if (process.env.VERCEL) {

        throw new Error(
            "Run image migration locally only"
        );

    }

    const requiredVariables = [

        "MONGO_URI",
        "CLOUDINARY_CLOUD_NAME",
        "CLOUDINARY_API_KEY",
        "CLOUDINARY_API_SECRET"

    ];

    for (const key of requiredVariables) {

        if (!process.env[key]) {

            throw new Error(`${key} is missing`);

        }

    }

    await mongoose.connect(

        process.env.MONGO_URI,

        {
            serverSelectionTimeoutMS: 10000
        }

    );

    console.log(
        "MongoDB connected for image migration"
    );

    let updated = 0;
    let skipped = 0;
    let failed = 0;

    const cache = new Map();

    const dryRun =
        process.argv.includes("--dry-run");

    async function migrateUrl(value) {

        if (typeof value !== "string") {
            return value;
        }

        let url;

        try {

            url = new URL(value);

        } catch {

            return value;

        }

        if (

            !["localhost", "127.0.0.1"].includes(
                url.hostname
            ) ||

            !url.pathname.startsWith("/images/")

        ) {

            return value;

        }

        const filename = decodeURIComponent(

            url.pathname.slice("/images/".length)

        );

        if (

            !/^[a-zA-Z0-9_-]+\.(jpg|jpeg|png|webp)$/i
                .test(filename)

        ) {

            throw new Error(
                "Invalid image filename"
            );

        }

        const localFile = path.join(

            uploadPath,

            filename

        );

        if (!fs.existsSync(localFile)) {

            throw new Error(
                `Missing local image: ${filename}`
            );

        }

        if (dryRun) {

            console.log(
                `Found legacy image: ${filename}`
            );

            return value;

        }

        if (cache.has(filename)) {

            return cache.get(filename);

        }

        const hash = crypto

            .createHash("sha256")

            .update(filename)

            .digest("hex");

        const publicId =
            `kubreebazzar/products/legacy_${hash}`;

        const result =
            await cloudinary.uploader.upload(

                localFile,

                {
                    public_id: publicId,

                    resource_type: "image",

                    overwrite: false
                }

            );

        if (!result.secure_url) {

            throw new Error(
                "Cloudinary did not return an image URL"
            );

        }

        cache.set(
            filename,
            result.secure_url
        );

        console.log(
            `Uploaded: ${filename}`
        );

        return result.secure_url;

    }

    try {

        const cursor = Product.find()

            .lean()

            .cursor();

        for await (const product of cursor) {

            try {

                const changes = {};

                const filter = {
                    _id: product._id
                };

                // Main product image.

                const mainImage =
                    await migrateUrl(product.image);

                if (mainImage !== product.image) {

                    changes.image = mainImage;

                    filter.image = product.image;

                }

                // Additional product images.

                if (Array.isArray(product.images)) {

                    const newImages = [];

                    for (const image of product.images) {

                        newImages.push(
                            await migrateUrl(image)
                        );

                    }

                    const changed = newImages.some(

                        (image, index) =>

                            image !== product.images[index]

                    );

                    if (changed) {

                        changes.images = newImages;

                        filter.images = product.images;

                    }

                }

                if (!Object.keys(changes).length) {

                    skipped++;

                    continue;

                }

                // Only image fields are updated.
                // Product ID, price, stock and name
                // remain unchanged.

                const result = await Product.updateOne(

                    filter,

                    {
                        $set: changes
                    },

                    {
                        runValidators: true,

                        timestamps: false
                    }

                );

                if (!result.matchedCount) {

                    throw new Error(
                        "Product changed during migration; run again"
                    );

                }

                updated++;

                console.log(
                    `Product ${product.id} image updated`
                );

            } catch (error) {

                failed++;

                console.error(

                    `Product ${product.id}:`,

                    error.message

                );

            }

        }

        console.log("============================");

        console.log(
            dryRun
                ? "IMAGE MIGRATION DRY RUN COMPLETE"
                : "IMAGE MIGRATION COMPLETE"
        );

        console.log("Updated:", updated);

        console.log("Skipped:", skipped);

        console.log("Failed:", failed);

        console.log("============================");

        if (failed > 0) {

            process.exitCode = 1;

        }

    } finally {

        await mongoose.disconnect();

    }

}

// ==========================================
// API NOT FOUND
// ==========================================

app.use((req, res) => {

    return fail(

        res,

        404,

        "API endpoint not found"

    );

});

// ==========================================
// GLOBAL ERROR HANDLER
// ==========================================

app.use((error, req, res, next) => {

    if (res.headersSent) {

        return next(error);

    }

    console.error(

        "SERVER ERROR:",

        error.name,

        error.code || "",

        error.http_code || ""

    );

    if (error.type === "entity.parse.failed") {

        return fail(
            res,
            400,
            "Invalid JSON request body"
        );

    }

    if (error.type === "entity.too.large") {

        return fail(
            res,
            413,
            "Request body is too large"
        );

    }

    if (error.code === "LIMIT_FILE_SIZE") {

        return fail(
            res,
            413,
            "Image size must be no larger than 4 MB"
        );

    }

    if (error instanceof multer.MulterError) {

        return fail(
            res,
            400,
            error.message
        );

    }

    if (

        error.name === "ValidationError" ||

        error.name === "CastError"

    ) {

        return fail(
            res,
            400,
            "Invalid or missing field values"
        );

    }

    if (error.code === 11000) {

        return fail(
            res,
            409,
            "Duplicate record already exists"
        );

    }

    const status =

        Number.isInteger(error.status) &&

        error.status >= 400 &&

        error.status < 600

            ? error.status

            : 500;

    return fail(

        res,

        status,

        status >= 500

            ? "Internal Server Error"

            : error.message

    );

});

// ==========================================
// LOCAL MIGRATION OR SERVER START
// ==========================================

if (process.argv.includes("--migrate-images")) {

    migrateLegacyImages().catch(async error => {

        console.error(
            "Migration failed:",
            error.message
        );

        await mongoose.disconnect();

        process.exitCode = 1;

    });

} else if (!process.env.VERCEL) {

    initializeDatabase()

        .then(() => {

            app.listen(port, () => {

                console.log(
                    "================================"
                );

                console.log(
                    "KubreeBazzar Backend Started"
                );

                console.log(
                    `Server Running on Port ${port}`
                );

                console.log(
                    `API URL: http://localhost:${port}`
                );

                console.log(
                    "Image Storage: Cloudinary"
                );

                console.log(
                    "Product Import:",
                    process.env.ENABLE_PRODUCT_IMPORT === "true"
                        ? "Enabled"
                        : "Disabled"
                );

                console.log(
                    "================================"
                );

            });

        })

        .catch(error => {

            console.error(

                "Server Startup Failed:",

                error.name,

                error.message

            );

            process.exit(1);

        });

}

// ==========================================
// VERCEL EXPORT
// ==========================================

module.exports = app;
