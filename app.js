const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");
const cors = require("cors");
const { rateLimit } = require("express-rate-limit");
const jwt = require("jsonwebtoken");
const dotenv = require("dotenv");
const helmet = require("helmet");

dotenv.config();

const app = express();

/* ===================== ENV ===================== */
const PORT = process.env.PORT || 3000;
const MONGODBURL = process.env.MONGODBURL;
const SECRETKEY = process.env.SECRETKEY;

/* ===================== MIDDLEWARE ===================== */
app.use(cors());
app.use(express.json());
app.use(helmet());

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
});
app.use(limiter);

/* ===================== DB CONNECTION ===================== */
async function connectDB() {
  try {
    await mongoose.connect(MONGODBURL);
    console.log("✅ MongoDB Connected");
  } catch (err) {
    console.error("❌ MongoDB Connection Failed:", err.message);
  }
}

/* ===================== MODELS ===================== */

// ➤Product Model
const productSchema = new mongoose.Schema(
  {
    title: { type: String, required: true },
    price: { type: Number, required: true },
    img: { type: String, required: true },
  },
  { timestamps: true }
);

const Product = mongoose.model("Product", productSchema);

// ➤User Model
const userSchema = new mongoose.Schema(
  {
    username: { type: String, required: true, unique: true },
    email: { type: String, required: true },
    password: { type: String, required: true },
  },
  { timestamps: true }
);

const User = mongoose.model("User", userSchema);

/* ===================== AUTH APIs ===================== */

// ➤SIGN UP
app.post("/signup", async (req, res) => {
  try {
    const { username, email, password } = req.body;

    const existingUser = await User.findOne({ username });
    if (existingUser)
      return res.status(400).json({ msg: "User already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);

    await User.create({
      username,
      email,
      password: hashedPassword,
    });

    res.status(201).json({ msg: "Registration successful" });
  } catch (error) {
    res.status(500).json({ msg: error.message });
  }
});

// ➤SIGN IN
app.post("/signin", async (req, res) => {
  try {
    const { username, password } = req.body;

    const user = await User.findOne({ username });
    if (!user)
      return res.status(404).json({ msg: "User not found" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch)
      return res.status(401).json({ msg: "Invalid credentials" });

    const token = jwt.sign(
      { userId: user._id, username: user.username },
      SECRETKEY,
      { expiresIn: "1h" }
    );

    res.json({ msg: "Login successful", token });
  } catch (error) {
    res.status(500).json({ msg: error.message });
  }
});

/* ===================== PRODUCT APIs ===================== */

// ➤ADD PRODUCT
app.post("/products", async (req, res) => {
  try {
    const { title, price, img } = req.body;

    await Product.create({ title, price, img });

    res.status(201).json({ msg: "Product added successfully" });
  } catch (error) {
    res.status(500).json({ msg: error.message });
  }
});

// vGET ALL PRODUCTS
app.get("/products", async (req, res) => {
  try {
    const products = await Product.find();
    res.json({ products });
  } catch (error) {
    res.status(500).json({ msg: error.message });
  }
});

// ➤GET PRODUCT BY ID
app.get("/products/:id", async (req, res) => {
  try {
    const product = await Product.findById(req.params.id);
    if (!product)
      return res.status(404).json({ msg: "Product not found" });

    res.json({ product });
  } catch (error) {
    res.status(500).json({ msg: error.message });
  }
});

// ➤UPDATE PRODUCT
app.put("/products/:id", async (req, res) => {
  try {
    await Product.findByIdAndUpdate(req.params.id, req.body, {
      new: true,
    });

    res.json({ msg: "Product updated successfully" });
  } catch (error) {
    res.status(500).json({ msg: error.message });
  }
});

// ➤DELETE PRODUCT
app.delete("/products/:id", async (req, res) => {
  try {
    await Product.findByIdAndDelete(req.params.id);
    res.json({ msg: "Product deleted successfully" });
  } catch (error) {
    res.status(500).json({ msg: error.message });
  }
});

/* ===================== SERVER ===================== */
app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
  connectDB();
});

