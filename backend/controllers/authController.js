import User from '../src/models/User.js';
import OtpModel from "../src/models/auth.js"
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { verifyFirebaseIdToken } from '../utils/firebaseAuth.js';
import crypto from 'crypto';
import otpModel from '../src/models/auth.js';
import transporter from "../config/mail.js"




// sign up function
export const signup = async (req, res) => {
  try {
    // fetch values from request
    const { name, email, password } = req.body;

    if (!name || name.trim().length < 2) {
      return res
        .status(400)
        .json({ message: 'Name must be at least 2 characters long' });
    }

    const passwordRegex = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;
    if (!password || !passwordRegex.test(password)) {
      return res.status(400).json({
        message:
          'Password must be at least 8 characters long, include an uppercase letter, a digit, and a special character',
      });
    }

    // check user exists or not
    const checkExisting = await User.findOne({ email });
    if (checkExisting) {
      return res.status(409).json({ message: 'User already exists' });
    }

    // hashing the password
    const hashedPassword = await bcrypt.hash(password, 10);

    // create new user document
    const newUser = new User({
      name,
      email,
      password: hashedPassword,
    });

    // save the new user in database
    await newUser.save();

    // generate token using jwt
    const token = jwt.sign({ userId: newUser._id }, process.env.JWT_SECRET, {
      expiresIn: '24h',
    });

    return res
      .status(201)
      .cookie('token', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 24 * 60 * 60 * 1000,
      })
      .json({ 
  message: 'User registered successfully',
  user: { _id: newUser._id, name: newUser.name, email: newUser.email }
});
  } catch (error) {
    // error handling
    console.error('Signup error:', error);
    return res.status(500).json({ message: 'Server error during signup' });
  }
};

// login function
export const login = async (req, res) => {
  try {
    // fetch user data from request
    const { email, password } = req.body;

    // check if email and password exist in request
    if (!email || !password) {
      return res
        .status(400)
        .json({ message: 'Email and password are required' });
    }

    // check if user exists or not
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(409).json({ message: 'User does not exist' });
    }

    // check password using bcrypt
    const passwordCheck = await bcrypt.compare(password, user.password);
    if (!passwordCheck) {
      return res.status(401).json({ message: 'Password does not match' });
    }

    // generate jwt token
    const token = jwt.sign({ userId: user._id }, process.env.JWT_SECRET, {
      expiresIn: '24h',
    });

    return res
      .status(200)
      .cookie('token', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 24 * 60 * 60 * 1000,
      })
      .json({ 
  message: 'Login successful',
  user: { _id: user._id, name: user.name, email: user.email }
});
  } catch (error) {
    // error handling
    console.log('Login error: ', error);
    return res.status(500).json({ message: 'Server error during login' });
  }
};

// access user details function
export const getUser = async (req, res) => {
  try {
    // fetch user data from request
    const user = await User.findById(req.userId).select('-password');
    if (!user) {
      return res
        .status(404)
        .json({ success: false, message: 'User not found' });
    }
    return res.status(200).json({ success: true, user: user });
  } catch (_error) {
    // error handling
    return res
      .status(500)
      .json({ message: 'Error fetching user data', success: false });
  }
};

// update profile function
export const updateProfile = async (req, res) => {
  try {
    // fetch values from request body
    const { name, currentPassword, newPassword } = req.body;

    // fetch current user
    const user = await User.findById(req.userId);

    // check user exists or not
    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'User not found',
      });
    }

    // update name if provided
    if (name) {
      user.name = name;
    }

    // update password if provided
    if (currentPassword && newPassword) {
      // compare current password
      const passwordCheck = await bcrypt.compare(
        currentPassword,
        user.password
      );

      // check password matches or not
      if (!passwordCheck) {
        return res.status(401).json({
          success: false,
          message: 'Current password is incorrect',
        });
      }

      // hash new password
      const hashedPassword = await bcrypt.hash(newPassword, 10);

      // update password
      user.password = hashedPassword;
    }

    // save updated user
    await user.save();

    return res.status(200).json({
      success: true,
      message: 'Profile updated successfully',
      user: {
        _id: user._id,
        name: user.name,
        email: user.email,
      },
    });
  } catch (error) {
    // error handling
    console.log('Profile update error:', error);

    return res.status(500).json({
      success: false,
      message: 'Server error while updating profile',
    });
  }
};








// logout function
export const logout = (req, res) => {
  res.clearCookie('token', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
  });
  return res.status(200).json({ message: 'Logout successful' });
};

// Google Authentication Login & Register
export const googleLogin = async (req, res) => {
  try {
    const { idToken } = req.body;

    if (!idToken) {
      return res.status(400).json({ message: 'Firebase ID Token is required' });
    }

    // Verify the Firebase ID Token using Google public keys
    let decodedToken;
    try {
      decodedToken = await verifyFirebaseIdToken(idToken);
    } catch (verifyError) {
      return res.status(401).json({ 
        message: 'Invalid or expired Firebase token', 
        error: verifyError.message 
      });
    }

    const { email, name } = decodedToken;
    if (!email) {
      return res.status(400).json({ message: 'Email is missing from the Google identity token' });
    }

    // Check if user already exists
    let user = await User.findOne({ email });

    if (!user) {
      // Create new user for Google registration
      // Generate a secure, random password to satisfy mongoose model validation constraints
      const randomPassword = crypto.randomBytes(32).toString('hex');
      const hashedPassword = await bcrypt.hash(randomPassword, 10);

      user = new User({
        name: name || email.split('@')[0],
        email,
        password: hashedPassword,
      });

      await user.save();
      console.log(`[GOOGLE AUTH] Created new user profile for: ${email}`);
    } else {
      console.log(`[GOOGLE AUTH] Logged in existing user: ${email}`);
    }

    // Generate JWT token (matches standard custom auth format)
    const token = jwt.sign({ userId: user._id }, process.env.JWT_SECRET, {
      expiresIn: process.env.JWT_EXPIRES_IN || '24h',
    });

    // Write token to HTTP-Only Cookie
    return res
      .status(200)
      .cookie('token', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 24 * 60 * 60 * 1000,
      })
      .json({
        message: 'Google sign-in successful',
        user: {
          _id: user._id,
          name: user.name,
          email: user.email,
        },
      });
  } catch (error) {
    console.error('[GOOGLE AUTH] Controller error:', error);
    return res.status(500).json({ message: 'Server error during Google authentication' });
  }
};









export const forgot = async (req, res) => {
  const { email } = req.body;



  

  try {
    if (!email) {
      return res.status(400).json({
        message: "Email cannot be empty",
        success: false,
      });
    }

    const isExist = await User.findOne({email});

    if (isExist) {
      const otp = String(Math.floor(100000 + Math.random() * 900000));

      const hashedotp = await bcrypt.hash(otp, 10);

     await otpModel.findOneAndDelete({email});


      await otpModel.create({
        email,
       otp :  hashedotp
      })


    

   
      if(!process.env.EMAIL_USER || !process.env.EMAIL_PASSWORD){
        console.log("Email credentials missing");

        console.log("OTP:", otp);

      return res.status(200).json({
      message:  "OTP generated locally",
         success: true,
      });


      }


      
      await transporter.sendMail({
        from: process.env.EMAIL_USER,
        to: email,
        subject: "OTP for password reset",
        text: `We received a request to reset your password. Your OTP is ${otp}. This OTP is valid for 5 minutes. If you did not request this, please ignore this email.`,
      });
    }



    return res.status(200).json({
      message: "If the account exists, an OTP has been sent.",
      success: true,
    });
  } catch (err) {
    console.log(err, "Error hai");

    return res.status(500).json({
      message: "Something went wrong",
      success: false,
      error : err
    });
  }
};



export const verifyOtp = async (req, res) => {
  const { otp, email } = req.body;

  try {
    if (!otp || !email) {
      return res.status(400).json({
        message: "Otp and email both are required",
        success: false,
      });
    }


        if(otp.length>6 || otp.length<6){
      return res.status(400).json({
        message : "Otp length should be equal to 6",
        success : falseUnAuthorized 
      })
    }


    const otprecord = await OtpModel.findOne({email})

    if (!otprecord) {
      return res.status(400).json({
        message: "Invalid Otp request",
        success: false,
      });
    }

    const otpCreatedTime = new Date(otprecord.createdAt).getTime();

    if (otpCreatedTime + 5 * 60 * 1000 < Date.now()) {
      return res.status(400).json({
        message: "Otp has been expired",
        success: false,
      });
    }

    const isOtpVerified = await bcrypt.compare(otp, otprecord.otp);

    if (!isOtpVerified)
      return res.status(401).json({
        message: "Otp is invalid",
        success: false,
      });

    await OtpModel.findOneAndDelete({email});

  const resetToken = jwt.sign(
    {email : email},
    process.env.JWT_RESET_PASSWORD,
    {expiresIn : "5m"}

  )      



  res.cookie("resetToken",resetToken,{
    httpOnly : true,
    secure : false,
    sameSite : "strict",
    maxAge : 5 * 60 * 1000
  })


    return res.status(200).json({
      message: "Otp verified successfully",
      success: true,
    });
  } catch (err) {
    console.log(err)
    return res.status(500).json({
      message: "Something went wrong",
      success: false,
    });
  }
};



export const setNewPassword = async (req,res)=>{

  const { password } = req.body;
  const resetToken = req?.cookies?.resetToken;

  try{
  if(!password){
    return res.status(400).json({
      message : "Password is required",
      success : false
    })
   
  }

  if(!resetToken){
    return res.status(401).json({
      message : "UnAuthorized Access",
      success : false
    })

  }



  const verified = jwt.verify(resetToken,process.env.JWT_RESET_PASSWORD);




  const user = await User.findOne({email : verified.email})

   if(!user){
    return res.status(400).json({
      message : "User not found",
      success : false
    })
  }


  const compareOldNew = await bcrypt.compare(password,user.password);

 


  if(compareOldNew){
    return res.status(400).json({
      message : "New Password cannot be same as Old Password",
      success : false
    })
  }


  const hashedpassword = await bcrypt.hash(password,10);


  await User.findOneAndUpdate({email : verified.email},{ password : hashedpassword})


  res.clearCookie("resetToken");


  return res.status(200).json({
    message : "Password reset Successfully",
    success : true
  })

  
}catch(err){


  return res.status(500).json({
    message : "Something went wrong",
    success : false
  })
}
}




