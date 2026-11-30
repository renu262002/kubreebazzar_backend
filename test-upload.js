
require("dotenv").config();

const cloudinary = require("cloudinary").v2;
const fs = require("fs");
const path = require("path");

cloudinary.config({
    cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
    api_key: process.env.CLOUDINARY_API_KEY,
    api_secret: process.env.CLOUDINARY_API_SECRET,
    secure: true
});

async function testUpload() {
    try {
        const folder = path.join(
            __dirname,
            "upload",
            "images"
        );

        const file = fs.readdirSync(folder).find(
            name => /\.(jpg|jpeg|png|webp)$/i.test(name)
        );

        if (!file) {
            throw new Error("No image found");
        }

        const imagePath = path.join(folder, file);

        console.log("Testing image:", file);

        const result = await new Promise(
            (resolve, reject) => {
                const stream =
                    cloudinary.uploader.upload_stream(
                        {
                            resource_type: "image",
                            public_id: "kubreebazzar_upload_test"
                        },
                        (error, result) => {
                            if (error) {
                                reject(error);
                            } else {
                                resolve(result);
                            }
                        }
                    );

                const input = fs.createReadStream(imagePath);
                input.on("error", reject);
                input.pipe(stream);
            }
        );

        console.log("UPLOAD SUCCESS");
        console.log(result.secure_url);

    } catch (error) {
        console.error("UPLOAD FAILED:", error);
        process.exitCode = 1;
    }
}

testUpload();
