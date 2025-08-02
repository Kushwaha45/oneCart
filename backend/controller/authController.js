import bcrypt from 'bcryptjs'
import { genToken } from './token.js';  
import User from "../model/userModel.js";
import validator from "validator";

export const registration = async (req, res) => {
    try {
        const { name, email, password } = req.body;

        const existUser = await User.findOne({ email });
        if (existUser) {
            return res.status(400).json({ message: "User already exists" });
        }

        if (!validator.isEmail(email)) {
            return res.status(400).json({ message: "Enter a valid Email" });
        }

        if (password.length < 8) {
            return res.status(400).json({ message: "Enter a strong password (min 8 chars)" });
        }

        const hashPassword = await bcrypt.hash(password, 10);
        const user = await User.create({ name, email, password: hashPassword });

        const token = genToken(user._id);
        res.cookie("token", token, {
            httpOnly: true,
            secure: false, // set true in production
            sameSite: "Strict",
            maxAge: 7 * 24 * 60 * 60 * 1000
        });

        return res.status(201).json(user);
    } catch (error) {
        console.error("Registration Error:", error);
        return res.status(500).json({ message: `Registration Error: ${error.message}` });
    }
};

export const login = async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = await User.findOne({ email });
        if (!user) {
            return res.status(404).json({ message: "User not found" });
        }

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({ message: "Incorrect password" });
        }

        const token = genToken(user._id);
        res.cookie("token", token, {
            httpOnly: true,
            secure: false,
            sameSite: "Strict",
            maxAge: 7 * 24 * 60 * 60 * 1000
        });

        return res.status(200).json(user);
    } catch (error) {
        console.error("Login Error:", error);
        return res.status(500).json({ message: `Login Error: ${error.message}` });
    }
};
