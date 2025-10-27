// Route POST cho web login: nhận form, xác thực, ghi log, redirect
const { User, systemLog } = require('./models');
const bcrypt = require('bcryptjs');

app.post('/web-login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const user = await User.findOne({ where: { username } });
    if (!user) {
      return res.redirect('/login?error=notfound');
    }
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) {
      return res.redirect('/login?error=wrongpass');
    }
    // Ghi log đăng nhập vào bảng systemLog
    try {
      await systemLog.create({
        userId: user.id,
        username: user.username,
        action: 'login',
        timestamp: new Date(),
        ip: req.ip
      });
    } catch (logErr) {
      // Nếu ghi log lỗi thì vẫn cho đăng nhập
    }
    // Lấy role
    const role = (user.role || '').toLowerCase();
    if (role === 'recruiter') {
      return res.redirect('/recruiter/home');
    } else if (role === 'applicant') {
      return res.redirect('/applicant/home');
    } else {
      return res.redirect('/');
    }
  } catch (err) {
    return res.redirect('/login?error=server');
  }
});
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const morgan = require('morgan');
const path = require('path');
require('dotenv').config();

const db = require('./config/database'); // Đảm bảo đường dẫn này đúng
const logger = require('./utils/logger'); // Đảm bảo đường dẫn này đúng
const routes = require('./routes'); // Đảm bảo đường dẫn này đúng

// Initialize express app
const app = express();
const PORT = process.env.PORT || 5000;

// Middleware
app.use(helmet()); // Security headers
app.use(cors()); // Enable CORS
app.use(express.json()); // Parse JSON bodies
app.use(express.urlencoded({ extended: true })); // Parse URL-encoded bodies
app.use(morgan('combined', { stream: { write: message => logger.info(message.trim()) } })); // HTTP request logging

// Static folder for uploads
app.use('/uploads', express.static(path.join(__dirname, '..', process.env.UPLOAD_DIR || 'uploads')));

// ----- MỚI: Phục vụ file tĩnh cho Frontend (CSS) -----
// Express sẽ tìm file trong thư mục 'static' khi có yêu cầu đến '/static/...'
app.use('/static', express.static(path.join(__dirname, 'static')));
// ---------------------------------------------------

// ----- SỬA: Root route - Chuyển hướng đến trang login -----
app.get('/', (req, res) => {
  // Thay vì trả về JSON, chuyển hướng đến trang đăng nhập
  res.redirect('/login');
});
// -------------------------------------------------------

// ----- MỚI: Routes để phục vụ các trang HTML Frontend -----
app.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, 'templates', 'login.html'));
});

app.get('/register', (req, res) => {
  res.sendFile(path.join(__dirname, 'templates', 'register.html'));
});

app.get('/forgot-password', (req, res) => {
  // Đảm bảo bạn có file forgot_password.html trong thư mục templates
  res.sendFile(path.join(__dirname, 'templates', 'forgot_password.html'));
});

app.get('/terms', (req, res) => {
  // Đảm bảo bạn có file terms.html trong thư mục templates
  res.sendFile(path.join(__dirname, 'templates', 'terms.html'));
});

// Route GET cho dashboard ứng viên
app.get('/applicant/home', (req, res) => {
  res.sendFile(path.join(__dirname, 'templates', 'applicant_home.html'));
});

// Route GET cho dashboard nhà tuyển dụng
app.get('/recruiter/home', (req, res) => {
  res.sendFile(path.join(__dirname, 'templates', 'recruiter_home.html'));
});
// ----------------------------------------------------

// API routes (Vẫn giữ nguyên)
app.use('/api', routes);

// Error handling middleware (Vẫn giữ nguyên)
app.use((err, req, res, next) => {
  logger.error(`${err.status || 500} - ${err.message} - ${req.originalUrl} - ${req.method} - ${req.ip}`);

  res.status(err.status || 500).json({
    success: false,
    message: err.message || 'Internal Server Error',
    ...(process.env.NODE_ENV === 'development' && { stack: err.stack })
  });
});

// Connect to database and start server (Vẫn giữ nguyên)
db.authenticate()
  .then(() => {
    logger.info('Database connection established successfully.');

    app.listen(PORT, () => {
      logger.info(`Server running on http://localhost:${PORT}`);
    });
  })
  .catch(err => {
    logger.error('Unable to connect to the database:', err);
    process.exit(1);
  });

// Handle unhandled promise rejections (Vẫn giữ nguyên)
process.on('unhandledRejection', (err) => {
  logger.error('Unhandled Promise Rejection:', err);
  process.exit(1);
});

module.exports = app;
