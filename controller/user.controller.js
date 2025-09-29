import User from "../model/User.model.js"
import crypto from "crypto"
import nodemailer from "nodemailer"
import jwt from "jsonwebtoken"
import bcrypt from "bcryptjs"

const registerUser = async (req, res) => {

    const { name, email, password } = req.body;
    if (!name || !email || !password) {
        return res.status(400).json({
            message: "All fields are required",
        })
    }

    try {
        const existingUser = await User.findOne({ email });
        if (existingUser) {
            return res.status(400).json({
                message: "User already exists",
            })
        }

        const user = await User.create({
            name,
            email,
            password,
        });

        if (!user) {
            res.status(400).json({
                message: "User not registered",
            })
        }

        const token = crypto.randomBytes(32).toString("hex");

        user.verificationToken = token;

        await user.save();

        const transporter = nodemailer.createTransport({
            host: process.env.MAILTRAP_HOST,
            port: process.env.MAILTRAP_PORT,
            secure: false, // true for 465, false for other ports
            auth: {
                user: process.env.MAILTRAP_USERNAME,
                pass: process.env.MAILTRAP_PASSWORD,
            },
        });

        const mailOption = {
            from: process.env.MAILTRAP_SENDEREMAIL,
            to: user.email,
            subject: "Verify your email",
            text: `Go on the following link: 
            ${process.env.BASE_URL}/api/v1/users/verify/${token}`,
        }

        await transporter.sendMail(mailOption);

        res.status(201).json({
            message: "User registered successfully",
            success: true,
        })

    } catch (error) {
        res.status(400).json({
            message: "User could not be registered",
            error,
            success: false,
        })
    }

};

const verifyUser = async (req, res) => {
    const { token } = req.params;

    if (!token) {
        return res.status(400).json({
            message: "Invalid token",
        })
    }


    const user = await User.findOne({ verificationToken: token });
    if (!user) {
        return res.status(400).json({
            message: "Token not valid",
        })
    }

    user.isVerified = true;
    user.verificationToken = undefined;

    await user.save()

}

const login = async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({
            message: "All fields are required",
        })
    }

    try {
        const user = await User.findOne({ email });

        if (!user) {
            return res.status(400).json({
                message: "Invalid email or password",
            })
        }

        const isMatch = await bcrypt.compare(password, user.password);

        if (!isMatch) {
            return res.status(400).json({
                message: "Invalid email or password",
            })
        }

        const token = jwt.sign(
            { id: user._id, role: user.role },
            process.env.JWT_SECRET,
            { expiresIn: "1d" }
        );

        const cookieOptions = {
            httpOnly: true,
            secure: true,
            maxAge: 24 * 60 * 60 * 1000,
        }

        res.cookie("token", token, cookieOptions);

        res.status(200).json({
            success: true,
            message: "Login Successful",
            token,
            user: {
                role: user.role,
                name: user.name,
                id: user._id,
            },
        })

    } catch (error) {
        res.status(400).json({
            message: "Could not login",
            error,
            success: false,
        })
    }

}

const getMe = async (req, res) => {
    try {
        const user = await User.findById(req.user.id).select('-password');
        if (!user) {
            return res.status(400).json({
                message: "User not found",
                success: false,
            })
        }

        res.status(200).json({
            user,
            success: true,
        })

    } catch (error) {
        return res.status(400).json({
            message: "Cannot get profile",
            success: false,
        })
    }
}

const logoutUser = async (req, res) => {
    try {

        res.cookie('token', "", {});
        res.status(200).json({
            message: "Logged out successfully",
            success: true,
        })

    } catch (error) {
        return res.status(400).json({
            message: "Couldn't log out",
            success: false,
        })
    }
}

const forgotPassword = async (req, res) => {
    try {

        const { email } = req.body;
        if (!email) {
            return res.status(400).json({
                message: "Email is required",
                success: false,
            })
        }

        const user = await User.findOne({ email });
        if (!user) {
            return res.status(400).json({
                message: "User not found",
                success: false,
            })
        }

        const token = crypto.randomBytes(32).toString("hex");

        user.resetPasswordToken = token;
        user.resetPasswordExpires = new Date(Date.now() + 10 * 60 * 1000);

        await user.save();

        const transporter = nodemailer.createTransport({
            host: process.env.MAILTRAP_HOST,
            port: process.env.MAILTRAP_PORT,
            secure: false, // true for 465, false for other ports
            auth: {
                user: process.env.MAILTRAP_USERNAME,
                pass: process.env.MAILTRAP_PASSWORD,
            },
        });

        const mailOption = {
            from: process.env.MAILTRAP_SENDEREMAIL,
            to: email,
            subject: "Reset Password",
            text: `Go to the following link to reset password: ${process.env.BASE_URL}/api/v1/users/reset-password/${token}`,
        }

        await transporter.sendMail(mailOption);

        res.status(200).json({
            message: "Password reset process initiated",
            success: true,
        })

    } catch (error) {
        return res.status(400).json({
            message: "Could not find 'forgot password'",
            success: false,
        })
    }
}

const resetPassword = async (req, res) => {

    const { token } = req.params;
    const { password } = req.body;

    if (!password) {
        return res.status(400).json({
            message: "Password is required",
            success: false,
        })
    }

    try {

        const user = await User.findOne({
            resetPasswordToken: token,
            resetPasswordExpires: { $gt: Date.now() }
        })

        if (!user) {
            return res.status(400).json({
                message: "User not found",
                success: false,
            })
        }

        user.password = password;
        user.resetPasswordToken = "";
        user.resetPasswordExpires = "";

        await user.save();

        res.status(200).json({
            message: "Password reset successfully",
            success: true,
        })

    } catch (error) {
        return res.status(400).json({
            message: "Could not reset password",
            success: false,
        })
    }

}

export { registerUser, verifyUser, login, getMe, logoutUser, forgotPassword, resetPassword };