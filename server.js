require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const session = require('express-session');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const FacebookStrategy = require('passport-facebook').Strategy;
const bcrypt = require('bcrypt');
const path = require('path');

const app = express();

/* ------------------ Mongoose Setup ------------------ */
mongoose.connect(process.env.MONGO_URI, { useNewUrlParser: true, useUnifiedTopology: true })
  .then(()=> console.log('✅ MongoDB connected'))
  .catch(err => console.error(err));

const userSchema = new mongoose.Schema({
  provider: { type: String, default: 'local' }, // local, google, facebook
  providerId: String,
  name: String,
  email: { type: String, lowercase: true },
  password: String, // Only for local users
  photo: String,
  createdAt: { type: Date, default: Date.now }
});
const User = mongoose.model('User', userSchema);

/* ------------------ Middleware Setup ------------------ */
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static('public'));

app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false } // use true in production with HTTPS
}));

app.use(passport.initialize());
app.use(passport.session());

passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser((id, done) => {
  User.findById(id).then(user => done(null, user)).catch(done);
});

/* ------------------ Google Strategy ------------------ */
passport.use(new GoogleStrategy({
  clientID: process.env.GOOGLE_CLIENT_ID,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET,
  callbackURL: process.env.GOOGLE_CALLBACK
}, async (accessToken, refreshToken, profile, done) => {
  try {
    const existing = await User.findOne({ provider: 'google', providerId: profile.id });
    if (existing) return done(null, existing);

    const newUser = await User.create({
      provider: 'google',
      providerId: profile.id,
      name: profile.displayName,
      email: profile.emails?.[0]?.value || '',
      photo: profile.photos?.[0]?.value || ''
    });

    done(null, newUser);
  } catch (err) {
    done(err);
  }
}));

/* ------------------ Facebook Strategy ------------------ */
passport.use(new FacebookStrategy({
  clientID: process.env.FACEBOOK_CLIENT_ID,
  clientSecret: process.env.FACEBOOK_CLIENT_SECRET,
  callbackURL: process.env.FACEBOOK_CALLBACK,
  profileFields: ['id', 'displayName', 'photos', 'email']
}, async (accessToken, refreshToken, profile, done) => {
  try {
    const existing = await User.findOne({ provider: 'facebook', providerId: profile.id });
    if (existing) return done(null, existing);

    const newUser = await User.create({
      provider: 'facebook',
      providerId: profile.id,
      name: profile.displayName,
      email: profile.emails?.[0]?.value || '',
      photo: profile.photos?.[0]?.value || ''
    });

    done(null, newUser);
  } catch (err) {
    done(err);
  }
}));

/* ------------------ Local Login Route ------------------ */
app.post('/auth/local', async (req, res, next) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password || password.length < 6) {
      return res.redirect('/login?error=' + encodeURIComponent('Please fill all fields correctly.'));
    }

    const existingUser = await User.findOne({ provider: 'local', email: email.toLowerCase() });

    if (existingUser) {
      const match = await bcrypt.compare(password, existingUser.password);
      if (!match) {
        return res.redirect('/login?error=' + encodeURIComponent('Incorrect password.'));
      }
      req.login(existingUser, (err) => {
        if (err) return next(err);
        return res.redirect('/dashboard');
      });
    } else {
      const hashed = await bcrypt.hash(password, 10);
      const newUser = await User.create({
        provider: 'local',
        name,
        email: email.toLowerCase(),
        password: hashed
      });

      req.login(newUser, (err) => {
        if (err) return next(err);
        return res.redirect('/dashboard');
      });
    }
  } catch (err) {
    console.error('Local auth error:', err);
    return res.redirect('/login?error=' + encodeURIComponent('Server error.'));
  }
});

/* ------------------ Social Routes ------------------ */
app.get('/auth/google', passport.authenticate('google', { scope: ['profile', 'email'] }));

app.get('/auth/google/callback',
  passport.authenticate('google', { failureRedirect: '/login' }),
  (req, res) => res.redirect('/dashboard')
);

app.get('/auth/facebook', passport.authenticate('facebook', { scope: ['email'] }));

app.get('/auth/facebook/callback',
  passport.authenticate('facebook', { failureRedirect: '/login' }),
  (req, res) => res.redirect('/dashboard')
);

/* ------------------ Protected Dashboard ------------------ */
function ensureAuth(req, res, next) {
  if (req.isAuthenticated()) return next();
  res.redirect('/login');
}

app.get('/dashboard', ensureAuth, (req, res) => {
  res.send(`
    <h1>Welcome, ${req.user.name}</h1>
    <p>Email: ${req.user.email}</p>
    ${req.user.photo ? `<img src="${req.user.photo}" width="80" />` : ''}
    <br><br>
    <a href="/logout">Logout</a>
  `);
});

/* ------------------ Login Page & Logout ------------------ */
app.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.get('/logout', (req, res) => {
  req.logout(err => {
    if (err) console.error(err);
    res.redirect('/login');
  });
});


// TEST ROUTE: Show all users
app.get('/users', async (req, res) => {
  try {
    const users = await User.find({});
    res.json(users); // browser me JSON me sab user ka data dikhega
  } catch (err) {
    res.status(500).send('Error fetching users');
  }
});
/* ------------------ Start Server ------------------ */
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 Server running on http://localhost:${PORT}`));
