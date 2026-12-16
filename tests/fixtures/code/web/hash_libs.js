const CryptoJS = require("crypto-js");
const b = CryptoJS.MD5(pw).toString();
const c = CryptoJS.SHA1(pw).toString();
const d = CryptoJS.SHA256(pw).toString();
