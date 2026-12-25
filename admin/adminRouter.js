// Router trang admin. Được gắn vào index.js bằng:
//   app.use(createAdminRouter(deps));
// deps: { express, mongoose, crypto, client, OWNER_ID, LinkModel, AdminModel, createBotEmbed, COLORS, PUBLIC_BASE_URL }

const bcrypt = require('bcryptjs');

const BCRYPT_ROUNDS = 12;
const MIN_PASSWORD_LEN = 12;
const MAX_FAILED_LOGINS = 5;
const LOCK_MS = 15 * 60 * 1000;
const SETUP_TTL_MS = 15 * 60 * 1000;
const TEMP_PASS_TTL_MS = 24 * 60 * 60 * 1000;
const ADMIN_SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const ADMIN_IDLE_MS = 60 * 60 * 1000;
const COOKIE_NAME = 'admin_sid';

function sha256(s) {
  return require('crypto').createHash('sha256').update(s).digest('hex');
}

function randomPassword(len = 16) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%&*';
  const bytes = require('crypto').randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i++) out += chars[bytes[i] % chars.length];
  return out;
}

function isValidUrl(u) {
  try {
    const p = new URL(u);
    return p.protocol === 'https:' || p.protocol === 'http:';
  } catch (_e) {
    return false;
  }
}

function parseCookies(header = '') {
  const out = {};
  header.split(';').forEach(part => {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

module.exports = function createAdminRouter(deps) {
  const { express, mongoose, client, OWNER_ID, LinkModel, AdminModel, createBotEmbed, COLORS, PUBLIC_BASE_URL } = deps;
  const router = express.Router();

  /* ---------- Model bổ sung ---------- */
  const AdminSessionSchema = new mongoose.Schema({
    tokenHash: { type: String, required: true, unique: true },
    userId: { type: String, required: true, index: true },
    expiresAt: { type: Number, required: true },
    lastSeenAt: { type: Number, required: true }
  });
  const PasswordSetupSchema = new mongoose.Schema({
    userId: { type: String, required: true, index: true },
    tokenHash: { type: String, required: true, unique: true },
    expiresAt: { type: Number, required: true },
    used: { type: Boolean, default: false }
  });
  const AdminLogSchema = new mongoose.Schema({
    at: { type: Number, default: () => Date.now() },
    actorId: String,
    action: String,
    detail: mongoose.Schema.Types.Mixed
  });
  const AdminSessionModel = mongoose.models.AdminSession || mongoose.model('AdminSession', AdminSessionSchema);
  const PasswordSetupModel = mongoose.models.PasswordSetup || mongoose.model('PasswordSetup', PasswordSetupSchema);
  const AdminLogModel = mongoose.models.AdminLog || mongoose.model('AdminLog', AdminLogSchema);

  // Trường bổ sung cho Admin: passwordHash, failedLogins, lockedUntil, mustChangePassword, tempPassExpiresAt
  // (schema Admin gốc chỉ có userId; Mongo vẫn lưu các trường thêm, đọc qua .lean() / updateOne)

  async function log(actorId, action, detail = {}) {
    try { await AdminLogModel.create({ actorId, action, detail }); } catch (_e) {}
  }

  async function notifyOwnerLog(actorId, action) {
    try {
      const owner = await client.users.fetch(OWNER_ID);
      await owner.send({ embeds: [createBotEmbed({
        title: `🛡️ LOG ADMIN: ${action}`,
        description: `Thực hiện bởi Discord ID \`${actorId}\``,
        color: COLORS.OWNER
      })] });
    } catch (_e) {}
  }

  async function isAdminId(userId) {
    if (userId === OWNER_ID) return true;
    return !!(await AdminModel.findOne({ userId }).lean());
  }

  // Gửi link đặt mật khẩu qua DM. Trả về true/false để báo owner nếu DM thất bại.
  async function sendSetupLink(userId) {
    const raw = require('crypto').randomBytes(32).toString('hex');
    await PasswordSetupModel.deleteMany({ userId, used: false });
    await PasswordSetupModel.create({ userId, tokenHash: sha256(raw), expiresAt: Date.now() + SETUP_TTL_MS });
    try {
      const user = await client.users.fetch(userId);
      const link = `${PUBLIC_BASE_URL}/admin?setup=${raw}`;
      await user.send({ embeds: [createBotEmbed({
        title: '🔐 Đặt mật khẩu quản trị',
        description: `Bạn vừa được thêm làm Admin. Bấm link để đặt mật khẩu riêng:\n\n${link}\n\nLink hết hạn sau 15 phút và chỉ dùng được một lần.`,
        user,
        color: COLORS.ADMIN
      })] });
      return true;
    } catch (_e) {
      return false;
    }
  }

  // Xác thực phiên admin. Trả về { userId, sessionDoc } hoặc null.
  async function requireAdmin(req, res, next) {
    const sid = parseCookies(req.headers.cookie)[COOKIE_NAME];
    if (!sid) return res.status(401).json({ success: false, message: 'Chưa đăng nhập' });
    const doc = await AdminSessionModel.findOne({ tokenHash: sha256(sid) });
    const now = Date.now();
    if (!doc || now > doc.expiresAt || now - doc.lastSeenAt > ADMIN_IDLE_MS) {
      if (doc) await AdminSessionModel.deleteOne({ _id: doc._id });
      return res.status(401).json({ success: false, message: 'Phiên đã hết hạn' });
    }
    if (!(await isAdminId(doc.userId))) {
      await AdminSessionModel.deleteOne({ _id: doc._id });
      return res.status(403).json({ success: false, message: 'Tài khoản không còn quyền admin' });
    }
    doc.lastSeenAt = now;
    await doc.save();
    req.adminId = doc.userId;
    next();
  }

  function requireOwner(req, res, next) {
    if (req.adminId !== OWNER_ID) return res.status(403).json({ success: false, message: 'Chỉ owner được thực hiện' });
    next();
  }

  // Đăng nhập: Discord ID + mật khẩu riêng
  router.post('/api/admin/login', express.json(), async (req, res) => {
    try {
      const { userId, password } = req.body || {};
      if (!userId || !password) return res.status(400).json({ success: false, message: 'Thiếu Discord ID hoặc mật khẩu' });

      if (!(await isAdminId(String(userId)))) {
        return res.status(401).json({ success: false, message: 'Thông tin đăng nhập không đúng' });
      }
      const adminRow = await AdminModel.findOne({ userId: String(userId) });
      if (!adminRow || !adminRow.passwordHash) {
        return res.status(403).json({ success: false, message: 'Tài khoản chưa đặt mật khẩu, hãy dùng link trong DM' });
      }
      if (adminRow.lockedUntil && Date.now() < adminRow.lockedUntil) {
        return res.status(429).json({ success: false, message: 'Tài khoản tạm khóa do nhập sai nhiều lần' });
      }

      const ok = await bcrypt.compare(String(password), adminRow.passwordHash);
      if (!ok) {
        adminRow.failedLogins = (adminRow.failedLogins || 0) + 1;
        if (adminRow.failedLogins >= MAX_FAILED_LOGINS) {
          adminRow.failedLogins = 0;
          adminRow.lockedUntil = Date.now() + LOCK_MS;
          await log(String(userId), 'login_locked', {});
        }
        await adminRow.save();
        await log(String(userId), 'login_failed', {});
        return res.status(401).json({ success: false, message: 'Thông tin đăng nhập không đúng' });
      }

      adminRow.failedLogins = 0;
      adminRow.lockedUntil = undefined;
      await adminRow.save();

      const raw = require('crypto').randomBytes(32).toString('hex');
      const now = Date.now();
      await AdminSessionModel.create({
        tokenHash: sha256(raw), userId: String(userId),
        expiresAt: now + ADMIN_SESSION_TTL_MS, lastSeenAt: now
      });
      await log(String(userId), 'login_success', {});

      res.cookie(COOKIE_NAME, raw, { httpOnly: true, secure: true, sameSite: 'strict', maxAge: ADMIN_SESSION_TTL_MS, path: '/' });
      return res.json({ success: true, mustChangePassword: !!adminRow.mustChangePassword });
    } catch (err) {
      console.error('Lỗi admin login:', err);
      return res.status(500).json({ success: false, message: 'Lỗi máy chủ' });
    }
  });

  router.post('/api/admin/logout', async (req, res) => {
    const sid = parseCookies(req.headers.cookie)[COOKIE_NAME];
    if (sid) await AdminSessionModel.deleteOne({ tokenHash: sha256(sid) });
    res.clearCookie(COOKIE_NAME, { path: '/' });
    res.json({ success: true });
  });

  // Kiểm tra link đặt mật khẩu có còn hợp lệ không (trang admin gọi khi có ?setup=)
  router.get('/api/admin/setup/check', async (req, res) => {
    const raw = String(req.query.token || '');
    const doc = raw && await PasswordSetupModel.findOne({ tokenHash: sha256(raw), used: false });
    const valid = !!doc && Date.now() < doc.expiresAt;
    res.json({ success: true, valid });
  });

  // Đặt mật khẩu bằng link DM (dùng một lần)
  router.post('/api/admin/setup', express.json(), async (req, res) => {
    try {
      const { token, password } = req.body || {};
      if (!token || !password || String(password).length < MIN_PASSWORD_LEN) {
        return res.status(400).json({ success: false, message: `Mật khẩu tối thiểu ${MIN_PASSWORD_LEN} ký tự` });
      }
      const doc = await PasswordSetupModel.findOne({ tokenHash: sha256(String(token)), used: false });
      if (!doc || Date.now() > doc.expiresAt) {
        return res.status(400).json({ success: false, message: 'Link không hợp lệ hoặc đã hết hạn' });
      }
      if (!(await isAdminId(doc.userId))) {
        return res.status(403).json({ success: false, message: 'Tài khoản không còn là admin' });
      }
      const hash = await bcrypt.hash(String(password), BCRYPT_ROUNDS);
      await AdminModel.updateOne(
        { userId: doc.userId },
        { $set: { passwordHash: hash, mustChangePassword: false, failedLogins: 0 }, $unset: { lockedUntil: '', tempPassExpiresAt: '' } },
        { upsert: true }
      );
      doc.used = true;
      await doc.save();
      await AdminSessionModel.deleteMany({ userId: doc.userId });
      await log(doc.userId, 'password_setup_by_link', {});
      return res.json({ success: true });
    } catch (err) {
      console.error('Lỗi admin setup:', err);
      return res.status(500).json({ success: false, message: 'Lỗi máy chủ' });
    }
  });

  // Đổi mật khẩu khi đang đăng nhập
  router.post('/api/admin/password', express.json(), requireAdmin, async (req, res) => {
    const { current, next } = req.body || {};
    if (!next || String(next).length < MIN_PASSWORD_LEN) {
      return res.status(400).json({ success: false, message: `Mật khẩu mới tối thiểu ${MIN_PASSWORD_LEN} ký tự` });
    }
    const row = await AdminModel.findOne({ userId: req.adminId });
    if (!row || !row.passwordHash || !(await bcrypt.compare(String(current || ''), row.passwordHash))) {
      return res.status(401).json({ success: false, message: 'Mật khẩu hiện tại không đúng' });
    }
    row.passwordHash = await bcrypt.hash(String(next), BCRYPT_ROUNDS);
    row.mustChangePassword = false;
    row.tempPassExpiresAt = undefined;
    await row.save();
    await log(req.adminId, 'password_changed', {});
    res.json({ success: true });
  });

  /* ---------- Quản lý link ---------- */
  router.get('/api/admin/links', requireAdmin, async (req, res) => {
    const docs = await LinkModel.find({}).lean();
    res.json({ success: true, links: docs.map(d => ({ category: d.category, links: d.links })) });
  });

  // Ghi toàn bộ nhóm link của một category. Cấu trúc: { free: { tên: url }, premium: { tên: url } }
  router.put('/api/admin/links/:category', express.json(), requireAdmin, async (req, res) => {
    const category = String(req.params.category);
    const links = req.body && req.body.links;
    if (!links || typeof links !== 'object') return res.status(400).json({ success: false, message: 'Dữ liệu link không hợp lệ' });

    for (const group of ['free', 'premium']) {
      const g = links[group] || {};
      for (const [name, url] of Object.entries(g)) {
        if (typeof url !== 'string' || !isValidUrl(url)) {
          return res.status(400).json({ success: false, message: `URL không hợp lệ: ${group} / ${name}` });
        }
      }
    }
    await LinkModel.updateOne({ category }, { $set: { links } }, { upsert: true });
    await log(req.adminId, 'links_updated', { category });
    res.json({ success: true });
  });

  /* ---------- Quản lý admin (chỉ owner) ---------- */
  router.get('/api/admin/users', requireAdmin, requireOwner, async (req, res) => {
    const rows = await AdminModel.find({}).lean();
    res.json({ success: true, admins: rows.map(r => ({
      userId: r.userId,
      hasPassword: !!r.passwordHash,
      mustChangePassword: !!r.mustChangePassword,
      locked: !!(r.lockedUntil && Date.now() < r.lockedUntil)
    })) });
  });

  // Thêm admin và gửi link đặt mật khẩu qua DM
  router.post('/api/admin/users', express.json(), requireAdmin, requireOwner, async (req, res) => {
    const userId = String((req.body || {}).userId || '').trim();
    if (!/^\d{17,20}$/.test(userId)) return res.status(400).json({ success: false, message: 'Discord ID không hợp lệ' });
    await AdminModel.updateOne({ userId }, { $set: { userId } }, { upsert: true });
    const sent = await sendSetupLink(userId);
    await log(req.adminId, 'admin_added', { userId, dmSent: sent });
    await notifyOwnerLog(req.adminId, `Thêm admin ${userId}`);
    res.json({ success: true, dmSent: sent });
  });

  // Gửi lại link DM cho admin chưa đặt mật khẩu
  router.post('/api/admin/users/:userId/resend', requireAdmin, requireOwner, async (req, res) => {
    const userId = String(req.params.userId);
    const sent = await sendSetupLink(userId);
    await log(req.adminId, 'setup_link_resent', { userId, dmSent: sent });
    res.json({ success: true, dmSent: sent });
  });

  // Mật khẩu tạm: hiện một lần cho owner, admin bị buộc đổi ở lần đăng nhập đầu
  router.post('/api/admin/users/:userId/temp-password', requireAdmin, requireOwner, async (req, res) => {
    const userId = String(req.params.userId);
    if (userId === OWNER_ID) return res.status(400).json({ success: false, message: 'Owner tự đổi mật khẩu trong trang này' });
    if (!(await isAdminId(userId))) return res.status(404).json({ success: false, message: 'Không tìm thấy admin' });
    const temp = randomPassword(16);
    const hash = await bcrypt.hash(temp, BCRYPT_ROUNDS);
    await AdminModel.updateOne(
      { userId },
      { $set: { passwordHash: hash, mustChangePassword: true, tempPassExpiresAt: Date.now() + TEMP_PASS_TTL_MS, failedLogins: 0 }, $unset: { lockedUntil: '' } },
      { upsert: true }
    );
    await AdminSessionModel.deleteMany({ userId });
    await log(req.adminId, 'temp_password_set', { userId });
    res.json({ success: true, tempPassword: temp, note: 'Hiển thị một lần. Mật khẩu hết hạn sau 24 giờ.' });
  });

  router.delete('/api/admin/users/:userId', requireAdmin, requireOwner, async (req, res) => {
    const userId = String(req.params.userId);
    if (userId === OWNER_ID) return res.status(400).json({ success: false, message: 'Không thể xóa owner' });
    await AdminModel.deleteOne({ userId });
    await AdminSessionModel.deleteMany({ userId });
    await PasswordSetupModel.deleteMany({ userId });
    await log(req.adminId, 'admin_removed', { userId });
    await notifyOwnerLog(req.adminId, `Xóa admin ${userId}`);
    res.json({ success: true });
  });

  /* ---------- Nhật ký ---------- */
  router.get('/api/admin/logs', requireAdmin, async (req, res) => {
    const rows = await AdminLogModel.find({}).sort({ at: -1 }).limit(200).lean();
    res.json({ success: true, logs: rows });
  });

  router.sendSetupLink = sendSetupLink;
  return router;
};
