
require("dotenv").config();

const port = Number(process.env.PORT) || 4000;

const express = require("express");
const app = express();

const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const path = require("path");
const cors = require("cors");
const fs = require("fs");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");

// ==========================================
// MIDDLEWARE
// ==========================================

app.use(cors({
  origin: [
    "http://localhost:3000",
    "http://localhost:5173",
    "https://kubreebazzar.com",
    "https://www.kubreebazzar.com",
    "https://kubreebazzar-frontend.vercel.app"
  ],
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"],
  credentials: true
}));

app.use(express.json({
    limit: "2mb"
}));

app.use(express.urlencoded({
    extended: true
}));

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

        return res.status(415).json({
            success: false,
            message: "Content-Type must be application/json"
        });

    }

    if (
        !req.body ||
        typeof req.body !== "object" ||
        Array.isArray(req.body) ||
        Object.keys(req.body).length === 0
    ) {

        return res.status(400).json({
            success: false,
            message: "JSON request body is required"
        });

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
// AUTOMATIC PRODUCT ID GENERATION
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

const generateProductId = async () => {

    const counter = await Counter.findByIdAndUpdate(

        "productId",

        {
            $inc: {
                sequence: 1
            }
        },

        {
            returnDocument: "after",
            upsert: true
        }

    );

    return counter.sequence;

};

// ==========================================
// JWT TOKEN GENERATION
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
// USER AUTHENTICATION MIDDLEWARE
// ==========================================

const authenticateUser = async (req, res, next) => {

    const authorization = req.headers.authorization;

    if (
        !authorization ||
        !authorization.startsWith("Bearer ")
    ) {

        return res.status(401).json({
            success: false,
            message: "Access token required"
        });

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

    } catch (error) {

        return res.status(401).json({
            success: false,
            message: "Invalid or expired token"
        });

    }

    try {

        if (!mongoose.isValidObjectId(decoded.id)) {

            return res.status(401).json({
                success: false,
                message: "Invalid token"
            });

        }

        const user = await Users.findById(decoded.id);

        if (!user) {

            return res.status(401).json({
                success: false,
                message: "User not found"
            });

        }

        req.user = user;

        next();

    } catch (error) {

        next(error);

    }

};

// ==========================================
// ADMIN AUTHORIZATION
// ==========================================

const adminOnly = (req, res, next) => {

    if (!req.user || req.user.role !== "admin") {

        return res.status(403).json({
            success: false,
            message: "Admin access only"
        });

    }

    next();

};

// ==========================================
// IMAGE UPLOAD DIRECTORY
// ==========================================

const uploadPath = path.join(

    __dirname,

    "upload",

    "images"

);

fs.mkdirSync(uploadPath, {
    recursive: true
});

// ==========================================
// MULTER STORAGE
// ==========================================

const storage = multer.diskStorage({

    destination: (req, file, cb) => {

        try {

            fs.mkdirSync(uploadPath, {
                recursive: true
            });

            cb(null, uploadPath);

        } catch (error) {

            cb(error);

        }

    },

    filename: (req, file, cb) => {

        const extension = path

            .extname(file.originalname)

            .toLowerCase();

        const filename =
            `product_${Date.now()}_${crypto.randomUUID()}${extension}`;

        cb(null, filename);

    }

});

// ==========================================
// MULTER CONFIGURATION
// ==========================================

const upload = multer({

    storage: storage,

    limits: {

        fileSize: 20 * 1024 * 1024,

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

        const extension = path

            .extname(file.originalname)

            .toLowerCase();

        if (

            allowedTypes.includes(file.mimetype) &&

            allowedExtensions.includes(extension)

        ) {

            cb(null, true);

        } else {

            const error = new Error(

                "Only JPG, PNG and WEBP images are allowed"

            );

            error.status = 400;

            cb(error);

        }

    }

});

// ==========================================
// SERVE UPLOADED IMAGES
// ==========================================

app.use("/images", express.static(uploadPath, {

    setHeaders: (res) => {

        res.setHeader(

            "X-Content-Type-Options",

            "nosniff"

        );

    }

}));

// ==========================================
// IMAGE UPLOAD API
// ADMIN ONLY
// ==========================================

app.post(

    "/upload",

    authenticateUser,

    adminOnly,

    upload.single("product"),

    (req, res) => {

        if (!req.file) {

            return res.status(400).json({

                success: false,

                message: "Please select an image"

            });

        }

        const baseUrl =

            process.env.PUBLIC_BASE_URL ||

            `http://localhost:${port}`;

        res.status(200).json({

            success: true,

            message: "Image Uploaded Successfully",

            image_url:
                `${baseUrl.replace(/\/$/, "")}/images/${req.file.filename}`

        });

    }

);

// ==========================================
// CUSTOMER SIGNUP API
// ==========================================

app.post(

    ["/signup", "/api/auth/signup"],

    requireJsonBody,

    async (req, res) => {

        const {

            name,

            email,

            password,

            phone

        } = req.body || {};

        if (

            typeof name !== "string" ||

            typeof email !== "string" ||

            typeof password !== "string" ||

            !name.trim() ||

            !email.trim() ||

            !password

        ) {

            return res.status(400).json({

                success: false,

                message: "Name, email and password are required"

            });

        }

        const normalizedEmail =

            email.trim().toLowerCase();

        if (

            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/
                .test(normalizedEmail)

        ) {

            return res.status(400).json({

                success: false,

                message: "Enter a valid email address"

            });

        }

        if (

            password.length < 8 ||

            Buffer.byteLength(password, "utf8") > 72

        ) {

            return res.status(400).json({

                success: false,

                message: "Password must be at least 8 characters and at most 72 bytes"

            });

        }

        const existingUser = await Users.findOne({

            email: normalizedEmail

        });

        if (existingUser) {

            return res.status(409).json({

                success: false,

                message: "Email already registered"

            });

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

        const token = generateToken(user);

        res.status(201).json({

            success: true,

            message: "Account Created Successfully",

            token,

            user: getSafeUser(user)

        });

    }

);

// ==========================================
// SHARED LOGIN FUNCTION
// ==========================================

const loginUser = (requiredRole) => {

    return async (req, res) => {

        try {

            const {

                email,

                password

            } = req.body || {};

            if (

                typeof email !== "string" ||

                typeof password !== "string" ||

                !email.trim() ||

                !password ||

                Buffer.byteLength(password, "utf8") > 72

            ) {

                return res.status(400).json({

                    success: false,

                    message: "Valid email and password are required"

                });

            }

            const normalizedEmail =

                email.trim().toLowerCase();

            const user = await Users.findOne({

                email: normalizedEmail,

                role: requiredRole

            }).select("+password");

            if (!user) {

                return res.status(401).json({

                    success: false,

                    message: "Invalid email or password"

                });

            }

            const validPassword =

                await bcrypt.compare(

                    password,

                    user.password

                );

            if (!validPassword) {

                return res.status(401).json({

                    success: false,

                    message: "Invalid email or password"

                });

            }

            const token = generateToken(user);

            return res.status(200).json({

                success: true,

                message:

                    requiredRole === "admin"

                        ? "Admin Login Successful"

                        : "Login Successful",

                token,

                user: getSafeUser(user)

            });

        } catch (error) {

            console.error(

                "LOGIN ERROR:",

                error.message

            );

            return res.status(500).json({

                success: false,

                message: "Internal Server Error"

            });

        }

    };

};

// ==========================================
// CUSTOMER LOGIN API
// ==========================================

app.post(

    ["/login", "/api/auth/login"],

    requireJsonBody,

    loginUser("customer")

);

// ==========================================
// ADMIN LOGIN API
// ==========================================

app.post(

    "/admin/login",

    requireJsonBody,

    loginUser("admin")

);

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

    const normalizedEmail =

        email.trim().toLowerCase();

    const existingAdmin = await Users.findOne({

        email: normalizedEmail

    });

    if (existingAdmin) {

        if (existingAdmin.role !== "admin") {

            throw new Error(

                "Admin email is already used by a customer"

            );

        }

        console.log("Admin Account Already Exists");

        return;

    }

    if (

        !password ||

        password.length < 12 ||

        Buffer.byteLength(password, "utf8") > 72

    ) {

        throw new Error(

            "Set an admin password of at least 12 characters and at most 72 bytes"

        );

    }

    const hashedPassword = await bcrypt.hash(

        password,

        12

    );

    await Users.create({

        name: "KubreeBazzar Admin",

        email: normalizedEmail,

        password: hashedPassword,

        role: "admin"

    });

    console.log(

        "Admin Account Created Successfully"

    );

};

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
// ADD PRODUCT API
// ==========================================

app.post(

    "/addproduct",

    authenticateUser,

    adminOnly,

    requireJsonBody,

    async (req, res) => {

        const data = getProductData(req.body || {});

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

            return res.status(400).json({

                success: false,

                message: "Name, image, category and prices are required"

            });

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

    }

);

// ==========================================
// IMPORT EXISTING PRODUCT API
// ORIGINAL PRODUCT ID PRESERVED
// ADMIN ONLY
// ==========================================

app.post(

    "/admin/importproduct",

    authenticateUser,

    adminOnly,

    requireJsonBody,

    async (req, res) => {

        // CHECK WHETHER MIGRATION IS ENABLED

        if (

            process.env.ENABLE_PRODUCT_IMPORT !== "true"

        ) {

            return res.status(403).json({

                success: false,

                message: "Product import is disabled"

            });

        }

        // VALIDATE ORIGINAL PRODUCT ID

        const id = req.body.id;

        if (

            !Number.isSafeInteger(id) ||

            id <= 0 ||

            id >= Number.MAX_SAFE_INTEGER

        ) {

            return res.status(400).json({

                success: false,

                message: "Invalid product ID"

            });

        }

        // GET PRODUCT DETAILS

        const data = getProductData(req.body);

        // CHECK EXISTING PRODUCT ID

        const existingProduct = await Product.findOne({

            id: id

        });

        if (existingProduct) {

            return res.status(409).json({

                success: false,

                message: "Product ID already exists"

            });

        }

        // VALIDATE PRODUCT NAME AND CATEGORY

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

            return res.status(400).json({

                success: false,

                message: "Valid name, category, image and prices are required"

            });

        }

        // VALIDATE UPLOADED PRODUCT IMAGE

        const baseUrl = (

            process.env.PUBLIC_BASE_URL ||

            `http://localhost:${port}`

        ).replace(/\/$/, "");

        const prefix = `${baseUrl}/images/`;

        const filename = data.image.startsWith(prefix)

            ? data.image.slice(prefix.length)

            : "";

        if (

            !/^product_[a-zA-Z0-9_-]+\.(jpg|jpeg|png|webp)$/
                .test(filename) ||

            !fs.existsSync(

                path.join(uploadPath, filename)

            )

        ) {

            return res.status(400).json({

                success: false,

                message: "Upload a valid product image first"

            });

        }

        // CREATE PRODUCT WITH ORIGINAL ID

        const product = new Product({

            ...data,

            id: id

        });

        await product.validate();

        // UPDATE COUNTER WITHOUT RESETTING IT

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

        // SAVE PRODUCT

        await product.save();

        return res.status(201).json({

            success: true,

            message: "Product Imported Successfully",

            product

        });

    }

);

// ==========================================
// REMOVE PRODUCT API
// ==========================================

app.post(

    "/removeproduct",

    authenticateUser,

    adminOnly,

    requireJsonBody,

    async (req, res) => {

        const id = Number(req.body?.id);

        if (

            !Number.isSafeInteger(id) ||

            id <= 0

        ) {

            return res.status(400).json({

                success: false,

                message: "Valid product ID required"

            });

        }

        const product =

            await Product.findOneAndDelete({

                id: id

            });

        if (!product) {

            return res.status(404).json({

                success: false,

                message: "Product Not Found"

            });

        }

        res.status(200).json({

            success: true,

            message: "Product Removed Successfully",

            id: product.id

        });

    }

);

// ==========================================
// UPDATE PRODUCT API
// ==========================================

app.put(

    "/updateproduct/:id",

    authenticateUser,

    adminOnly,

    requireJsonBody,

    async (req, res) => {

        const id = Number(req.params.id);

        if (

            !Number.isSafeInteger(id) ||

            id <= 0

        ) {

            return res.status(400).json({

                success: false,

                message: "Valid product ID required"

            });

        }

        const data = getProductData(req.body || {});

        if (Object.keys(data).length === 0) {

            return res.status(400).json({

                success: false,

                message: "No valid product fields provided"

            });

        }

        const product = await Product.findOneAndUpdate(

            {
                id: id
            },

            {

                $set: data

            },

            {

                returnDocument: "after",

                runValidators: true

            }

        );

        if (!product) {

            return res.status(404).json({

                success: false,

                message: "Product Not Found"

            });

        }

        res.status(200).json({

            success: true,

            message: "Product Updated Successfully",

            product

        });

    }

);


// ==========================================
// BULK STOCK UPDATE API
// ADMIN ONLY
// ==========================================

app.put(
    "/admin/bulkstock",

    authenticateUser,

    adminOnly,

    requireJsonBody,

    async (req, res) => {

        const {
            stock,
            category,
            productIds,
            onlyOutOfStock
        } = req.body;

        // VALIDATE STOCK

        if (
            !Number.isSafeInteger(stock) ||
            stock < 0
        ) {
            return res.status(400).json({
                success: false,
                message: "Enter a valid stock quantity"
            });
        }

        const filter = {};

        // FILTER BY CATEGORY

        if (
            typeof category !== "string" ||
            !category.trim()
        ) {
            return res.status(400).json({
                success: false,
                message: "Select a valid category"
            });
        }

        if (category !== "all") {
            filter.category = category.trim();
        }

        // FILTER SELECTED PRODUCTS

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

                return res.status(400).json({
                    success: false,
                    message: "Select valid products"
                });

            }

            filter.id = {
                $in: [...new Set(productIds)]
            };

        }

        // UPDATE ONLY OUT OF STOCK

        if (onlyOutOfStock === true) {

            filter.stock = {
                $lte: 0
            };

        }

        // UPDATE MONGODB PRODUCTS

        const result = await Product.updateMany(

            filter,

            {
                $set: {
                    stock: stock
                }
            },

            {
                runValidators: true
            }

        );

        return res.status(200).json({

            success: true,

            message: "Stock Updated Successfully",

            matchedCount: result.matchedCount,

            modifiedCount: result.modifiedCount,

            stock: stock

        });

    }

);


// ==========================================
// SHOW ALL PRODUCTS - CUSTOMER WEBSITE
// ==========================================

app.get("/allproducts", async (req, res) => {

    const products = await Product.find({

        available: true

    }).sort({

        createdAt: -1

    });

    res.status(200).json(products);

});

// ==========================================
// GET SINGLE PRODUCT
// ==========================================

app.get("/product/:id", async (req, res) => {

    const id = Number(req.params.id);

    if (

        !Number.isSafeInteger(id) ||

        id <= 0

    ) {

        return res.status(400).json({

            success: false,

            message: "Invalid Product ID"

        });

    }

    const product = await Product.findOne({

        id: id,

        available: true

    });

    if (!product) {

        return res.status(404).json({

            success: false,

            message: "Product Not Found"

        });

    }

    res.status(200).json({

        success: true,

        product

    });

});

// ==========================================
// ADMIN - VIEW ALL PRODUCTS
// ==========================================

app.get(

    "/admin/products",

    authenticateUser,

    adminOnly,

    async (req, res) => {

        const products = await Product.find()

            .sort({

                createdAt: -1

            });

        res.status(200).json(products);

    }

);

// ==========================================
// ADMIN - VIEW ALL CUSTOMERS
// ==========================================

app.get(

    "/admin/users",

    authenticateUser,

    adminOnly,

    async (req, res) => {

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

    }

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
// ADMIN DASHBOARD API
// ==========================================

app.get(

    "/admin/dashboard",

    authenticateUser,

    adminOnly,

    async (req, res) => {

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

    }

);

// ==========================================
// 404 ROUTE HANDLER
// ==========================================

app.use((req, res) => {

    res.status(404).json({

        success: false,

        message: "API endpoint not found"

    });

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

        error.type || ""

    );

    // INVALID JSON

    if (error.type === "entity.parse.failed") {

        return res.status(400).json({

            success: false,

            message: "Invalid JSON request body"

        });

    }

    // REQUEST BODY TOO LARGE

    if (error.type === "entity.too.large") {

        return res.status(413).json({

            success: false,

            message: "Request body is too large"

        });

    }

    // IMAGE SIZE ERROR

    if (error.code === "LIMIT_FILE_SIZE") {

        return res.status(413).json({

            success: false,

            message: "Image size must be smaller than 20 MB"

        });

    }

    // MULTER ERROR

    if (error instanceof multer.MulterError) {

        return res.status(400).json({

            success: false,

            message: error.message

        });

    }

    // MONGODB VALIDATION ERROR

    if (

        error.name === "ValidationError" ||

        error.name === "CastError"

    ) {

        return res.status(400).json({

            success: false,

            message: "Invalid or missing field values"

        });

    }

    // DUPLICATE RECORD

    if (error.code === 11000) {

        return res.status(409).json({

            success: false,

            message: "Duplicate record already exists"

        });

    }

    const status =

        Number.isInteger(error.status) &&

        error.status >= 400 &&

        error.status < 600

            ? error.status

            : 500;

    return res.status(status).json({

        success: false,

        message:

            status >= 500

                ? "Internal Server Error"

                : error.message

    });

});


// ==========================================
// BULK STOCK UPDATE API
// ADMIN ONLY
// ==========================================



// ==========================================
// DATABASE CONNECTION AND SERVER START
// ==========================================

const startServer = async () => {

    try {

        // CHECK MONGODB URI

        if (!process.env.MONGO_URI) {

            throw new Error(

                "MONGO_URI is missing in .env"

            );

        }

        // CHECK JWT SECRET

        if (

            !process.env.JWT_SECRET ||

            process.env.JWT_SECRET.length < 32

        ) {

            throw new Error(

                "Set a strong JWT_SECRET in .env"

            );

        }

        // CONNECT MONGODB

        await mongoose.connect(

            process.env.MONGO_URI

        );

        console.log(

            "MongoDB Connected Successfully"

        );

        await Users.init();

        await Product.init();

        // INITIALIZE PRODUCT COUNTER

        const highestProduct =

            await Product.findOne()

                .sort({

                    id: -1

                })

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

        // CREATE ADMIN ACCOUNT

        await createAdmin();

        // START EXPRESS SERVER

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

                "Upload Folder:", uploadPath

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

    } catch (error) {

        console.error(

            "Server Startup Failed:",

            error.message

        );

        process.exit(1);

    }

};

startServer();
