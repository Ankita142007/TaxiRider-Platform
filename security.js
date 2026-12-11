/* =========================================================
   security.js — Agomoni shared Information Security module
   Link in the <head> of every page:
       <script src="security.js"></script>
   ========================================================= */
(function (global) {
"use strict";

/* ---------- CONFIG ---------- */
const CFG = {
  loginPage: "Login.html",
  protectedPages: ["dashboard.html", "history.html", "book.html", "suggestion.html", "fare.html"],
  warnAfterMs: 90 * 1000,      // show warning modal
  logoutAfterMs: 120 * 1000,   // auto logout
  passwordMaxAgeDays: 30,
  otpTtlMs: 2 * 60 * 1000,     // OTP valid for 2 minutes
  commonPasswords: ["12345678", "password", "qwerty", "123456789", "qwerty123", "password1", "admin123", "iloveyou"]
};
const DAY = 24 * 60 * 60 * 1000;

const QUESTIONS = {
  pet:    { en: "What was the name of your first pet?",       bn: "আপনার প্রথম পোষা প্রাণীর নাম কী ছিল?" },
  school: { en: "What was the name of your primary school?",  bn: "আপনার প্রাথমিক বিদ্যালয়ের নাম কী?" },
  city:   { en: "In which city were you born?",               bn: "আপনি কোন শহরে জন্মেছিলেন?" },
  food:   { en: "What was your favourite childhood food?",    bn: "ছোটবেলার আপনার প্রিয় খাবার কী ছিল?" }
};

const STR = {
  en: { title: "Are you still there?",
        text: "You have been inactive. For your security you will be logged out in {n} seconds.",
        stay: "Stay Logged In", out: "Log Out Now" },
  bn: { title: "আপনি কি এখনও আছেন?",
        text: "আপনি নিষ্ক্রিয় আছেন। নিরাপত্তার জন্য {n} সেকেন্ডের মধ্যে আপনাকে লগআউট করা হবে।",
        stay: "লগইন থাকুন", out: "এখনই লগআউট" }
};

function lang() { return localStorage.getItem("lang") === "bn" ? "bn" : "en"; }

/* =========================================================
   1. HASHING (Web Crypto SHA-256)
   NOTE: crypto.subtle only works on https:// or http://localhost
   ========================================================= */
async function sha256(text) {
  if (!global.crypto || !global.crypto.subtle) {
    throw new Error("Web Crypto unavailable. Open the site via http://localhost or https://");
  }
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

function randomHex(bytes) {
  const a = new Uint8Array(bytes || 16);
  crypto.getRandomValues(a);
  return Array.from(a).map(b => b.toString(16).padStart(2, "0")).join("");
}

/* salted SHA-256 → hex string */
function hashPassword(password, salt) {
  return sha256((salt || "") + ":" + password);
}

function generateOTP() {
  const n = new Uint32Array(1);
  crypto.getRandomValues(n);
  return String(n[0] % 1000000).padStart(6, "0");
}

/* =========================================================
   2. USER STORE + PASSWORD POLICY
   ========================================================= */
function getUsers() {
  try { return JSON.parse(localStorage.getItem("users")) || []; } catch (e) { return []; }
}
function saveUsers(list) { localStorage.setItem("users", JSON.stringify(list)); }
function digits(s) { return String(s || "").replace(/\D/g, ""); }

function findUser(id) {
  id = String(id || "").trim().toLowerCase();
  if (!id) return null;
  const isEmail = id.indexOf("@") !== -1;
  const d = digits(id);
  return getUsers().find(u =>
    (isEmail && String(u.email).toLowerCase() === id) ||
    (!isEmail && d.length >= 10 && digits(u.phone).slice(-10) === d.slice(-10))
  ) || null;
}

function updateUser(user) {
  const list = getUsers();
  const i = list.findIndex(u => u.email === user.email);
  if (i > -1) { list[i] = user; saveUsers(list); }
}

/* returns {checks, passed, valid, label:"weak"|"medium"|"strong"} */
function checkPassword(pw) {
  pw = pw || "";
  const checks = {
    length: pw.length >= 8,
    upper: /[A-Z]/.test(pw),
    lower: /[a-z]/.test(pw),
    number: /\d/.test(pw),
    special: /[^A-Za-z0-9]/.test(pw),
    common: pw.length > 0 && CFG.commonPasswords.indexOf(pw.toLowerCase()) === -1
  };
  const passed = ["length", "upper", "lower", "number", "special"].filter(k => checks[k]).length;
  const valid = passed === 5 && checks.common;
  let label = "weak";
  if (pw && checks.common) {
    if (valid) label = pw.length >= 10 ? "strong" : "medium";
    else if (passed >= 4) label = "medium";
  }
  return { checks, passed, valid, label };
}

/* blocks reuse of current + last 3 passwords */
async function isPasswordReused(user, pw) {
  const list = [{ hash: user.passHash, salt: user.salt }].concat(user.passwordHistory || []);
  for (const e of list) {
    if (e && e.hash && (await hashPassword(pw, e.salt)) === e.hash) return true;
  }
  return false;
}

async function setPassword(user, pw) {
  user.passwordHistory = [{ hash: user.passHash, salt: user.salt }]
    .concat(user.passwordHistory || []).slice(0, 3);
  user.salt = randomHex(16);
  user.passHash = await hashPassword(pw, user.salt);
  user.passwordUpdatedAt = Date.now();
  updateUser(user);
  return user;
}

function isPasswordExpired(user) {
  return !user.passwordUpdatedAt ||
         (Date.now() - user.passwordUpdatedAt) > CFG.passwordMaxAgeDays * DAY;
}

/* =========================================================
   3. SESSION + ROUTE GUARD
   (sessionStorage → session dies when the tab closes)
   ========================================================= */
function startSession(user) {
  sessionStorage.setItem("session", JSON.stringify({ email: user.email, loginAt: Date.now() }));
}
function getSession() {
  try { return JSON.parse(sessionStorage.getItem("session")); } catch (e) { return null; }
}
function getCurrentUser() {
  const s = getSession();
  return s ? findUser(s.email) : null;
}
function isAuthenticated() { return !!getCurrentUser(); }

function guard() {
  if (isAuthenticated()) return true;
  location.replace(CFG.loginPage + "?reason=auth");
  return false;
}

function logout(reason) {
  stopInactivity();
  sessionStorage.removeItem("session");
  location.replace(CFG.loginPage + (reason ? "?reason=" + encodeURIComponent(reason) : ""));
}

/* =========================================================
   4. INACTIVITY TRACKER (warn @90s, logout @120s)
   ========================================================= */
let timer = null, last = Date.now(), warned = false, modal = null;
const EVENTS = ["mousemove", "mousedown", "keydown", "click", "scroll", "touchstart"];

function onActivity() { if (!warned) last = Date.now(); }  // once warned, only the button resets

function buildModal() {
  if (modal) return;
  modal = document.createElement("div");
  modal.className = "sec-overlay";
  modal.setAttribute("role", "alertdialog");
  modal.setAttribute("aria-modal", "true");
  modal.innerHTML =
    '<div class="sec-modal">' +
    '<h3 id="secWarnTitle"></h3><p id="secWarnText"></p>' +
    '<div class="sec-row"><button class="sec-btn" id="secStay"></button>' +
    '<button class="sec-btn alt" id="secOut"></button></div></div>';
  document.body.appendChild(modal);
  modal.querySelector("#secStay").onclick = stay;
  modal.querySelector("#secOut").onclick = function () { logout(); };
}

function stay() {
  warned = false;
  last = Date.now();
  if (modal) modal.classList.remove("open");
}

function showWarning(secLeft) {
  buildModal();
  const s = STR[lang()];
  warned = true;
  modal.querySelector("#secWarnTitle").textContent = s.title;
  modal.querySelector("#secWarnText").textContent = s.text.replace("{n}", secLeft);
  modal.querySelector("#secStay").textContent = s.stay;
  modal.querySelector("#secOut").textContent = s.out;
  modal.classList.add("open");
}

function tick() {
  const idle = Date.now() - last;
  if (idle >= CFG.logoutAfterMs) { logout("timeout"); return; }
  if (idle >= CFG.warnAfterMs) showWarning(Math.max(1, Math.ceil((CFG.logoutAfterMs - idle) / 1000)));
}

function startInactivity() {
  if (timer) return;
  last = Date.now();
  warned = false;
  EVENTS.forEach(e => addEventListener(e, onActivity, { passive: true }));
  timer = setInterval(tick, 1000);
}

function stopInactivity() {
  if (timer) clearInterval(timer);
  timer = null;
  EVENTS.forEach(e => removeEventListener(e, onActivity));
}

/* =========================================================
   5. MASKING + XSS SANITIZER
   ========================================================= */
/* "+91 98XXXXXX10" */
function maskPhone(p) {
  let d = digits(p);
  if (!d) return "";
  let cc = "+91";
  if (d.length > 10) { cc = "+" + d.slice(0, d.length - 10); d = d.slice(-10); }
  if (d.length < 6) return "X".repeat(d.length);
  return cc + " " + d.slice(0, 2) + "X".repeat(d.length - 4) + d.slice(-2);
}

/* "an****@gmail.com" */
function maskEmail(e) {
  e = String(e || "");
  const i = e.lastIndexOf("@");
  if (i < 1) return e ? "****" : "";
  const local = e.slice(0, i), domain = e.slice(i);
  return (local.length <= 2 ? local.slice(0, 1) : local.slice(0, 2)) + "****" + domain;
}

/* "XXXX-XXXX-XXXX-5678" */
function maskCard(c) {
  const d = digits(c);
  return "XXXX-XXXX-XXXX-" + (d.length >= 4 ? d.slice(-4) : "XXXX");
}

/* Escape HTML special chars — use before putting user data in innerHTML */
function sanitizeHTML(input) {
  return String(input == null ? "" : input).replace(/[&<>"'`\/]/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;", "/": "&#47;" }[c];
  });
}

/* Remove tags entirely from free-text input */
function stripTags(input) {
  return String(input == null ? "" : input).replace(/<[^>]*>/g, "").trim();
}

/* =========================================================
   6. SHARED MODAL / MESSAGE STYLES (matches Agomoni theme)
   ========================================================= */
function injectStyles() {
  if (document.getElementById("sec-style")) return;
  const s = document.createElement("style");
  s.id = "sec-style";
  s.textContent =
    ".sec-overlay{position:fixed;inset:0;background:rgba(0,0,0,0.78);display:none;align-items:center;justify-content:center;z-index:99999;padding:15px}" +
    ".sec-overlay.open{display:flex}" +
    ".sec-modal{background:rgba(25,25,25,0.96);border:1px solid rgba(255,255,255,0.12);border-left:4px solid #ff7a00;border-radius:15px;padding:28px;width:100%;max-width:400px;color:white;font-family:'Poppins','Noto Sans Bengali',sans-serif;text-align:center;backdrop-filter:blur(15px);max-height:92vh;overflow-y:auto}" +
    ".sec-modal h3{margin-bottom:10px;color:#ff7a00}" +
    ".sec-modal p{margin-bottom:12px;color:#ddd;font-size:14px;line-height:1.5}" +
    ".sec-modal input,.sec-modal select{width:100%;padding:12px;margin:6px 0;border:none;border-radius:8px;background:rgba(255,255,255,0.1);color:white}" +
    ".sec-row{display:flex;gap:10px;margin-top:10px}" +
    ".sec-btn{flex:1;width:100%;padding:12px;margin-top:8px;background:linear-gradient(45deg,#ff7a00,#ff4500);border:none;border-radius:8px;color:white;font-weight:bold;cursor:pointer;font-family:inherit}" +
    ".sec-btn.alt{background:rgba(255,255,255,0.12)}" +
    ".sec-msg{display:none;padding:10px;border-radius:8px;margin-bottom:12px;font-size:13px;text-align:left;line-height:1.4}" +
    ".sec-msg.show{display:block}" +
    ".sec-msg.error{background:rgba(255,59,59,0.15);border:1px solid #ff3b3b}" +
    ".sec-msg.success{background:rgba(46,204,113,0.15);border:1px solid #2ecc71}" +
    ".sec-msg.info{background:rgba(255,122,0,0.15);border:1px solid #ff7a00}";
  document.head.appendChild(s);
}

/* =========================================================
   7. AUTO-INIT
   ========================================================= */
const page = (location.pathname.split("/").pop() || "index.html").toLowerCase();
if (CFG.protectedPages.indexOf(page) > -1) guard();   // runs immediately (script is in <head>)

function init() {
  injectStyles();
  if (isAuthenticated()) startInactivity();
}
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
else init();

/* ---------- PUBLIC API ---------- */
global.Security = {
  CFG, QUESTIONS,
  sha256, hashPassword, randomHex, generateOTP,
  getUsers, saveUsers, findUser, updateUser,
  checkPassword, isPasswordReused, setPassword, isPasswordExpired,
  startSession, getSession, getCurrentUser, isAuthenticated, guard, logout,
  startInactivity, stopInactivity,
  maskPhone, maskEmail, maskCard, sanitizeHTML, stripTags
};

})(window);
