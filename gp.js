/* ═══════════════════════════════════════════
   GOD PANEL — gp.js
   CRM Pro · Super Admin
═══════════════════════════════════════════ */

import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.0/firebase-app.js";
import {
  getAuth, signInWithEmailAndPassword, signOut,
  onAuthStateChanged, signInWithPopup, GoogleAuthProvider
} from "https://www.gstatic.com/firebasejs/10.12.0/firebase-auth.js";
import {
  getFirestore, collection, doc, getDoc, getDocs,
  addDoc, updateDoc, deleteDoc, query, orderBy,
  limit, where, serverTimestamp, setDoc, writeBatch
} from "https://www.gstatic.com/firebasejs/10.12.0/firebase-firestore.js";

/* ── FIREBASE CONFIG ── */
const FB = {
  apiKey:"AIzaSyADBjDBVaUf9axFugJd05dcpoULx5cBdJ0",
  authDomain:"crm-pro-v2-c965b.firebaseapp.com",
  projectId:"crm-pro-v2-c965b",
  storageBucket:"crm-pro-v2-c965b.firebasestorage.app",
  messagingSenderId:"226400560500",
  appId:"1:226400560500:web:b37669d6ae25c4162eb821"
};
const app  = initializeApp(FB);
const auth = getAuth(app);
const db   = getFirestore(app);
/* Real super-admin UID is set at deploy time; this placeholder is not a live account. */
const SUPER_ADMIN_UID = "REPLACE_WITH_SUPER_ADMIN_UID";
/* ══════════════════════════════════════════════════════
   TOTP — Two-Factor Authentication (RFC 6238)
   Pure Web Crypto — no external library
══════════════════════════════════════════════════════ */
const TOTP = {
  async generateSecret(){
    const bytes = crypto.getRandomValues(new Uint8Array(20));
    return this._b32Encode(bytes);
  },
  _b32Encode(buf){
    const A='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let r='',bits=0,val=0;
    for(let i=0;i<buf.length;i++){ val=(val<<8)|buf[i]; bits+=8; while(bits>=5){ r+=A[(val>>>(bits-5))&31]; bits-=5; } }
    if(bits>0) r+=A[(val<<(5-bits))&31];
    return r;
  },
  _b32Decode(s){
    const A='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    s=s.toUpperCase().replace(/=+$/,''); let bits=0,val=0; const r=[];
    for(let i=0;i<s.length;i++){ const idx=A.indexOf(s[i]); if(idx===-1) continue; val=(val<<5)|idx; bits+=5; if(bits>=8){ r.push((val>>>(bits-8))&255); bits-=8; } }
    return new Uint8Array(r);
  },
  async _compute(secret, counter){
    const key=await crypto.subtle.importKey('raw',this._b32Decode(secret),{name:'HMAC',hash:'SHA-1'},false,['sign']);
    const data=new ArrayBuffer(8);
    new DataView(data).setUint32(4,counter,false);
    const sig=await crypto.subtle.sign('HMAC',key,data);
    const arr=new Uint8Array(sig);
    const off=arr[19]&0xf;
    const code=(((arr[off]&0x7f)<<24)|(arr[off+1]<<16)|(arr[off+2]<<8)|arr[off+3])%1000000;
    return code.toString().padStart(6,'0');
  },
  async verify(secret, token, win=1){
    if(!secret||!token) return false;
    const t=Math.floor(Date.now()/30000);
    for(let i=-win;i<=win;i++){ if(await this._compute(secret,t+i)===token.replace(/\s/g,'')) return true; }
    return false;
  },
  getOtpUrl(secret,email){ return `otpauth://totp/GOD%20PANEL:${encodeURIComponent(email)}?secret=${secret}&issuer=GOD%20PANEL&algorithm=SHA1&digits=6&period=30`; }
};

/* ══════════════════════════════════════════════════════
   SUB-ADMIN ROLES SYSTEM
   Roles: 'superadmin' | 'admin' | 'viewer'
   Collection: god_admins/{uid}
   Fields: uid, email, displayName, role, totpSecret?, createdAt, createdBy, active
══════════════════════════════════════════════════════ */
let CURRENT_ROLE = null;
let CURRENT_ADMIN_DATA = null;

function isSuperAdmin(){ return CURRENT_ROLE === 'superadmin'; }
function isAdminRole(){  return CURRENT_ROLE === 'admin' || CURRENT_ROLE === 'superadmin'; }
function isViewerOnly(){ return CURRENT_ROLE === 'viewer'; }

function guardWrite(action){
  if(isViewerOnly()){
    showToast(`⛔ Viewer role cannot ${action}.`,'error');
    return false;
  }
  return true;
}

async function resolveRole(user){
  if(user.uid === SUPER_ADMIN_UID){
    CURRENT_ROLE = 'superadmin';
    CURRENT_ADMIN_DATA = { uid:user.uid, email:user.email, role:'superadmin', displayName:user.displayName };
    return true;
  }
  try {
    const snap = await getDoc(doc(db,'god_admins',user.uid));
    if(snap.exists() && snap.data().active !== false){
      CURRENT_ROLE = snap.data().role || 'viewer';
      CURRENT_ADMIN_DATA = { ...snap.data(), uid:user.uid };
      return true;
    }
  } catch(e){ console.warn('[resolveRole]',e); }
  return false;
}

function applyRoleUI(){
  const viewer = isViewerOnly();
  const superadmin = isSuperAdmin();
  document.body.classList.toggle('viewer-mode', viewer);
  document.querySelectorAll('[data-role-require]').forEach(el=>{
    const req = el.dataset.roleRequire;
    if(req==='superadmin') el.style.display = superadmin ? '' : 'none';
    if(req==='admin')      el.style.display = isAdminRole() ? '' : 'none';
  });
  document.querySelectorAll('[data-role-disable]').forEach(el=>{
    const req = el.dataset.roleDisable;
    if(req==='viewer') el.disabled = viewer;
  });
  const roleEl = document.querySelector('.sb-urole');
  if(roleEl) roleEl.textContent = CURRENT_ROLE === 'superadmin' ? 'SUPER ADMIN' : CURRENT_ROLE === 'admin' ? 'ADMIN' : 'VIEWER';
}

/* ── 2FA State ── */
let _pendingUser = null;
let _pendingOtpSecret = null;

async function check2FA(user){
  if(user.uid === SUPER_ADMIN_UID){
    try {
      const snap = await getDoc(doc(db,'god_2fa',user.uid));
      if(snap.exists() && snap.data().enabled && snap.data().secret){
        _pendingOtpSecret = snap.data().secret;
        return true;
      }
    } catch(e){}
  } else {
    try {
      const snap = await getDoc(doc(db,'god_admins',user.uid));
      if(snap.exists() && snap.data().totpSecret && snap.data().totpEnabled){
        _pendingOtpSecret = snap.data().totpSecret;
        return true;
      }
    } catch(e){}
  }
  return false;
}

window.show2FAPrompt = (user) => {
  _pendingUser = user;
  const el = document.getElementById('totpVerifyModal');
  if(el){ el.classList.add('open'); document.getElementById('totpInput').value=''; document.getElementById('totpInput').focus(); }
};

window.verify2FA = async () => {
  const token = document.getElementById('totpInput').value.trim();
  const errEl = document.getElementById('totpErr');
  errEl.style.display='none';
  if(!token||token.length!==6){ errEl.textContent='Enter 6-digit code.'; errEl.style.display='block'; return; }
  const ok = await TOTP.verify(_pendingOtpSecret, token);
  if(!ok){ errEl.textContent='❌ Invalid code. Try again.'; errEl.style.display='block'; return; }
  document.getElementById('totpVerifyModal').classList.remove('open');
  await completeLogin(_pendingUser);
  _pendingUser = null; _pendingOtpSecret = null;
};

window.skip2FA = async () => {
  document.getElementById('totpVerifyModal').classList.remove('open');
  if(_pendingUser){ await completeLogin(_pendingUser); _pendingUser=null; }
};

async function completeLogin(user){
  const allowed = await resolveRole(user);
  if(!allowed){ await signOut(auth); return; }
  document.getElementById('loginScreen').style.display='none';
  document.getElementById('app').style.display='block';
  const email=user.email||'';
  document.getElementById('sbAv').textContent      = initials(user.displayName||email);
  document.getElementById('sbAv').style.background = avatarColor(email);
  document.getElementById('sbUname').textContent   = user.displayName||email.split('@')[0];
  applyRoleUI();
  resetInact();
  applyLang();
  startRoleGuard();
  await logAdmin('login',{email,role:CURRENT_ROLE});
  initApp();
}


/* ════════════════════════════════════════════
   READ COUNTER (Firestore Spark plan guard)
════════════════════════════════════════════ */
const RC = {
  KEY:'gp_reads', DATE_KEY:'gp_reads_date', LIMIT:50000,
  get(){ return parseInt(localStorage.getItem(this.KEY)||'0'); },
  today(){ return new Date().toISOString().slice(0,10); },
  check(){
    const saved = localStorage.getItem(this.DATE_KEY);
    if(saved !== this.today()){ this.reset(); }
  },
  add(n=1){
    this.check();
    const v = this.get() + n;
    localStorage.setItem(this.KEY, v);
    localStorage.setItem(this.DATE_KEY, this.today());
    this.render(); return v;
  },
  reset(){
    localStorage.setItem(this.KEY,'0');
    localStorage.setItem(this.DATE_KEY, this.today());
    this.render();
  },
  render(){
    const n = this.get();
    const pct = Math.min(n/this.LIMIT*100,100);
    const el    = document.getElementById('readCounter');
    const pill  = document.getElementById('readsPill');
    const fillEl= document.getElementById('reads-fill');
    const nEl   = document.getElementById('reads-n');
    const pctEl = document.getElementById('reads-pct');
    if(el)    el.textContent = n.toLocaleString();
    if(pill){ pill.classList.toggle('warn',pct>60); pill.classList.toggle('danger',pct>85); }
    if(fillEl) fillEl.style.width = pct+'%';
    if(nEl)    nEl.textContent = n.toLocaleString();
    if(pctEl)  pctEl.textContent = pct.toFixed(1)+'%';
    /* ── Firebase Plan Panel sync ── */
    const fbFill = document.getElementById('fb-reads-fill');
    const fbUsed = document.getElementById('fb-reads-used');
    const fbLeft = document.getElementById('fb-reads-left');
    const fbSync = document.getElementById('fb-last-sync');
    if(fbFill) fbFill.style.width = pct+'%';
    if(fbUsed) fbUsed.textContent = n.toLocaleString();
    if(fbLeft) fbLeft.textContent = Math.max(0, this.LIMIT - n).toLocaleString();
    if(fbSync) fbSync.textContent = new Date().toLocaleTimeString('ar-EG',{hour:'2-digit',minute:'2-digit'});
    /* Auth users count */
    const authMeta = document.getElementById('fb-auth-meta');
    const authFill = document.getElementById('fb-auth-fill');
    const totalBadge = document.querySelector('.stat-card .stat-num');
    if(authMeta && totalBadge){
      const uCount = parseInt(totalBadge.textContent.replace(/,/g,''))||0;
      const uPct   = Math.min(uCount/10000*100,100);
      authMeta.textContent = uCount.toLocaleString()+' مستخدم مسجل';
      if(authFill) authFill.style.width = uPct+'%';
    }
  }
};
RC.check(); RC.render();
/* ════════════════════════════════════════════
   THEME SYSTEM — Dark / Light toggle
   PART 2: gp.js additions
════════════════════════════════════════════ */

(function(){
  var t = localStorage.getItem("gp_theme") || "dark";
  document.documentElement.setAttribute("data-theme", t);
  var apply = function(){
    var ic = document.getElementById("themeIcon");
    var bn = document.getElementById("themeBtn");
    if(!ic) return;
    ic.className = t === "light" ? "fas fa-moon" : "fas fa-sun";
    if(bn) bn.title = t === "light" ? "Switch to Dark Mode" : "Switch to Light Mode";
  };
  if(document.readyState === "loading"){
    document.addEventListener("DOMContentLoaded", apply, {once:true});
  } else { apply(); }
})();

/* ── 2. Internal helper — يحدّث الأيقونة والـ title ── */
function _updateThemeIcon(theme){
  var icon = document.getElementById("themeIcon");
  var btn  = document.getElementById("themeBtn");
  if(!icon) return;
  icon.className = theme === "light" ? "fas fa-moon" : "fas fa-sun";
  if(btn) btn.title = theme === "light" ? "Switch to Dark Mode" : "Switch to Light Mode";
}

/* ── 3. window.toggleTheme — مربوط بزرار الـ topbar ── */
window.toggleTheme = () => {
  const curr = document.documentElement.getAttribute("data-theme") || "dark";
  const next = curr === "light" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("gp_theme", next);
  _updateThemeIcon(next);
  if(window.showToast){
    window.showToast(next === "light" ? "☀️  Light mode" : "🌙  Dark mode", "info");
  }
};



/* ════════════════════════════════════════════
   TRANSLATION SYSTEM (AR / EN)
════════════════════════════════════════════ */
const T = {
  en:{
    overview:'Overview', usersGroup:'Users', finance:'Finance',
    system:'System', management:'Management', superAdmin:'SUPER ADMIN',
    dashboard:'Dashboard', allUsers:'All Users', banned:'Banned',
    payments:'Payments', issues:'Issues', auditLogs:'Audit Logs',
    analytics:'Analytics', announcements:'Announcements', settings:'Settings', firebase:'Firebase — سجل النشاط',
    totalUsers:'Total Users', active:'Active', revenue:'Revenue', openIssues:'Open Issues',
    newRegistrations:'New Registrations', viewAll:'View All →', openIssuesPanel:'Open Issues',
    businessBreakdown:'Business Breakdown',
    searchUsers:'Search name, email, phone…', allTypes:'All Types',
    allPlans:'All Plans', allStatus:'All Status', csvExport:'CSV', refresh:'Refresh',
    banAction:'Ban', deleteAction:'Delete', clearAction:'Clear',
    collected:'Collected', pendingLabel:'Pending', failedLabel:'Failed',
    searchPayment:'Search user or amount…', allStatuses:'All Status',
    searchIssues:'Search issues…', allPriority:'All Priority',
    searchLogs:'Search logs…', allActions:'All Actions',
    regs14:'Registrations — Last 14 Days', rev6:'Revenue — Last 6 Months',
    bizTypes:'Business Types', userActivity:'User Activity',
    issueRes:'Issue Resolution', planDist:'Plan Distribution',
    newAnn:'New Announcement', sentAnns:'Sent Announcements',
    annTitleLbl:'Title', annMsg:'Message', annTarget:'Target Users',
    annType:'Type', sendAnn:'Send Announcement',
    firestoreUsage:'Firestore Read Usage', autoLogout:'Auto-Logout Timer',
    firebaseInfo:'Firebase Info', dataExport:'Data Export',
    resetCounter:'Reset Counter', save:'Save',
    exportUsers:'Export All Users CSV', exportPayments:'Export All Payments CSV',
    inactHint:'Auto-logout after this period of inactivity.',
    signIn:'Sign In', signInGoogle:'Sign in with Google',
  },
  ar:{
    overview:'نظرة عامة', usersGroup:'المستخدمون', finance:'المالية',
    system:'النظام', management:'الإدارة', superAdmin:'سوبر أدمن',
    dashboard:'لوحة التحكم', allUsers:'كل المستخدمين', banned:'المحظورون',
    payments:'المدفوعات', issues:'المشكلات', auditLogs:'سجل الأنشطة',
    analytics:'التحليلات', announcements:'الإعلانات', settings:'الإعدادات',
    totalUsers:'إجمالي المستخدمين', active:'النشطون', revenue:'الإيرادات', openIssues:'مشكلات مفتوحة',
    newRegistrations:'تسجيلات جديدة', viewAll:'عرض الكل ←', openIssuesPanel:'مشكلات مفتوحة',
    businessBreakdown:'توزيع الأعمال',
    searchUsers:'ابحث بالاسم أو الإيميل أو التليفون…', allTypes:'كل الأنواع',
    allPlans:'كل الخطط', allStatus:'كل الحالات', csvExport:'CSV', refresh:'تحديث',
    banAction:'حظر', deleteAction:'حذف', clearAction:'مسح',
    collected:'محصّل', pendingLabel:'معلّق', failedLabel:'فاشل',
    searchPayment:'ابحث باسم المستخدم أو المبلغ…', allStatuses:'كل الحالات',
    searchIssues:'ابحث في المشكلات…', allPriority:'كل الأولويات',
    searchLogs:'ابحث في السجلات…', allActions:'كل الأحداث',
    regs14:'التسجيلات — آخر 14 يوم', rev6:'الإيرادات — آخر 6 أشهر',
    bizTypes:'أنواع الأعمال', userActivity:'نشاط المستخدمين',
    issueRes:'حل المشكلات', planDist:'توزيع الخطط',
    newAnn:'إعلان جديد', sentAnns:'الإعلانات المُرسلة',
    annTitleLbl:'العنوان', annMsg:'الرسالة', annTarget:'الجمهور المستهدف',
    annType:'النوع', sendAnn:'إرسال الإعلان',
    firestoreUsage:'استهلاك Firestore', autoLogout:'مؤقت الخروج التلقائي',
    firebaseInfo:'معلومات Firebase', dataExport:'تصدير البيانات',
    resetCounter:'إعادة تعيين العداد', save:'حفظ',
    exportUsers:'تصدير كل المستخدمين CSV', exportPayments:'تصدير كل المدفوعات CSV',
    inactHint:'تسجيل الخروج التلقائي بعد هذه المدة من عدم النشاط.',
    signIn:'تسجيل الدخول', signInGoogle:'الدخول بجوجل',
  }
};
let currentLang = localStorage.getItem('gp_lang') || 'en';
function t(key){ return T[currentLang]?.[key] || T.en[key] || key; }

window.toggleLang = () => {
  currentLang = currentLang === 'en' ? 'ar' : 'en';
  localStorage.setItem('gp_lang', currentLang);
  applyLang();
};
function applyLang() {
  const isAr = currentLang === 'ar';
  document.documentElement.dir  = isAr ? 'rtl' : 'ltr';
  document.documentElement.lang = isAr ? 'ar'  : 'en';
  const btn = document.getElementById('langBtn');
  if(btn) btn.textContent = isAr ? '🇬🇧 EN' : '🇸🇦 AR';
  document.querySelectorAll('[data-t]').forEach(el => { el.textContent = t(el.dataset.t); });
  document.querySelectorAll('[data-tp]').forEach(el => { el.placeholder = t(el.dataset.tp); });
  updatePageNames();
  const activePg = document.querySelector('.sb-item.active');
  if(activePg) {
    const pg = activePg.dataset.page;
    const tb = document.getElementById('topbarTitle');
    if(tb) tb.textContent = pageNames[pg] || pg;
  }
}
function updatePageNames(){
  pageNames.dashboard    = t('dashboard');
  pageNames.users        = t('allUsers');
  pageNames.banned       = t('banned');
  pageNames.payments     = t('payments');
  pageNames.issues       = t('issues');
  pageNames.logs         = t('auditLogs');
  pageNames.analytics    = t('analytics');
  pageNames.announcements= t('announcements');
  pageNames.settings     = t('settings');
}

/* ════════════════════════════════════════════
   HELPERS
════════════════════════════════════════════ */
/* BUG FIX #5: try/catch on fmtDate and fmtDatetime */
const fmtDate = ts => {
  try {
    if(!ts) return '—';
    const d = ts.toDate ? ts.toDate() : new Date(ts);
    if(isNaN(d)) return '—';
    return d.toLocaleDateString('en-GB',{day:'2-digit',month:'short',year:'numeric'});
  } catch { return '—'; }
};
const fmtDatetime = ts => {
  try {
    if(!ts) return '—';
    const d = ts.toDate ? ts.toDate() : new Date(ts);
    if(isNaN(d)) return '—';
    return d.toLocaleDateString('en-GB',{day:'2-digit',month:'short',year:'numeric'})
      +' '+d.toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'});
  } catch { return '—'; }
};

const avatarColor = s => {
  const c=['#5c8aff','#8b5cf6','#00e5a0','#ff4060','#ffb340','#00d4ff','#f472b6','#10b981'];
  let h=0; for(const ch of (s||'A')) h=(h*31+ch.charCodeAt(0))%c.length;
  return c[h];
};
const initials = s => (s||'?').split(' ').map(x=>x[0]||'').join('').slice(0,2).toUpperCase();
/* BUG FIX #3: Added general_sales */
const ptLabel = tp => ({
  gym:'Gym', restaurant:'Restaurant', teacher_crm:'Education',
  clinic:'Clinic', retail:'Retail', ngo:'NGO',
  real:'Real Estate', general_sales:'General Sales', other:'Other'
}[tp] || tp || '—');

const planBadge = p => {
  const m={free:'bg-gray',basic:'bg-blue',pro:'bg-purple',enterprise:'bg-amber'};
  return `<span class="badge ${m[p]||'bg-gray'}">${p||'free'}</span>`;
};
const statusBadge = u => {
  if(u.banned) return '<span class="badge bg-red">Banned</span>';
  if(u.deleted) return '<span class="badge bg-gray">Deleted</span>';
  if(u.active===false) return '<span class="badge bg-gray">Inactive</span>';
  return '<span class="badge bg-green">Active</span>';
};
const isActive = u => u.active!==false && !u.deleted && !u.banned;

/* ════════════════════════════════════════════
   UI HELPERS
════════════════════════════════════════════ */
(function(){
  const DURATION=3500, MAX_VISIBLE=4;
  let container;
  function getContainer(){
    if(container && document.body.contains(container)) return container;
    container=document.getElementById('toastContainer');
    if(!container){
      container=document.createElement('div');
      container.id='toastContainer';
      container.style.cssText='position:fixed;bottom:1.5rem;right:1.5rem;display:flex;flex-direction:column-reverse;gap:.5rem;z-index:9999;pointer-events:none;';
      document.body.appendChild(container);
    }
    return container;
  }
  function removeToast(el){ el.style.animation='toastOut .25s ease forwards'; setTimeout(()=>el.remove(),260); }
  window.showToast = (msg, type='success') => {
    const icons={success:'fas fa-circle-check',error:'fas fa-circle-xmark',warn:'fas fa-triangle-exclamation',info:'fas fa-circle-info'};
    const colors={success:'var(--green)',error:'var(--red)',warn:'var(--amber)',info:'var(--accent)'};
    const c=getContainer();
    const visible=c.querySelectorAll('.toast-item');
    if(visible.length>=MAX_VISIBLE) removeToast(visible[visible.length-1]);
    const el=document.createElement('div');
    el.className='toast-item';
    el.style.cssText='display:flex;align-items:center;gap:.6rem;background:var(--card);border:1px solid var(--border);padding:.65rem 1rem;border-radius:10px;min-width:240px;max-width:340px;box-shadow:0 4px 16px rgba(0,0,0,.25);pointer-events:all;cursor:pointer;animation:toastIn .3s ease;font-size:.82rem;font-weight:500;';
    el.innerHTML=`<i class="${icons[type]||icons.success}" style="color:${colors[type]||colors.success};font-size:1rem;flex-shrink:0;"></i><span style="flex:1;line-height:1.35;">${msg}</span><i class="fas fa-xmark" style="color:var(--sub);font-size:.8rem;flex-shrink:0;"></i>`;
    el.addEventListener('click',()=>removeToast(el));
    c.prepend(el);
    el._to=setTimeout(()=>removeToast(el),DURATION);
  };
})();

window.openModal  = id => document.getElementById(id).classList.add('open');
window.closeModal = id => document.getElementById(id).classList.remove('open');
document.querySelectorAll('.overlay').forEach(o=>o.addEventListener('click',e=>{ if(e.target===o) o.classList.remove('open'); }));

let _confirmCb=null;
window.showConfirm = (title,msg,cb,icon='danger') => {
  document.getElementById('confirmTitle').textContent = title;
  document.getElementById('confirmMsg').textContent   = msg;
  document.getElementById('confirmIcon').innerHTML    = icon==='warn'?'<i class="fas fa-triangle-exclamation"></i>':'<i class="fas fa-trash-can"></i>';
  _confirmCb = cb;
  document.getElementById('confirmBox').classList.add('open');
};
window.closeConfirm = () => document.getElementById('confirmBox').classList.remove('open');
document.getElementById('confirmOk').onclick = () => { closeConfirm(); _confirmCb?.(); };

const field = (lbl,val,fallback='—') =>
  `<div class="field-row"><span class="field-lbl">${lbl}</span><div class="field-val">${val||fallback}</div></div>`;

window.toggleEye = () => {
  const inp  = document.getElementById('god_pass');
  const ic   = document.getElementById('eyeIcon');
  const show = inp.type==='password';
  inp.type   = show ? 'text' : 'password';
  ic.className = show ? 'fas fa-eye-slash' : 'fas fa-eye';
};

/* ════════════════════════════════════════════
   INACTIVITY TIMER
════════════════════════════════════════════ */
let _inactTimer, _inactInterval, INACT_MINS=30;
function resetInact(){
  clearTimeout(_inactTimer); clearInterval(_inactInterval);
  const bar  = document.getElementById('timerBar');
  const warn = document.getElementById('inactWarn');
  if(bar) bar.style.transform='scaleX(1)';
  if(warn) warn.style.display='none';
  let left = INACT_MINS*60;
  _inactTimer = setTimeout(()=>doLogout(true), INACT_MINS*60*1000);
  _inactInterval = setInterval(()=>{
    left--;
    if(bar) bar.style.transform=`scaleX(${left/(INACT_MINS*60)})`;
    if(left<=300){
      if(warn){ warn.style.display='flex'; document.getElementById('inactCount').textContent=Math.ceil(left/60); }
    }
    if(left<=0) clearInterval(_inactInterval);
  },1000);
}
['click','keydown','mousemove','scroll','touchstart'].forEach(e=>
  document.addEventListener(e,resetInact,{passive:true})
);
window.saveInactSetting = () => {
  const v=parseInt(document.getElementById('inactSetting').value);
  if(v>=5&&v<=120){ INACT_MINS=v; resetInact(); showToast(`Auto-logout set to ${v} minutes.`); }
  else showToast('Enter a value between 5 and 120.','warn');
};

/* CLOCK */
setInterval(()=>{
  const el=document.getElementById('topbarTime');
  if(el) el.textContent=new Date().toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit',second:'2-digit'});
},1000);

/* ════════════════════════════════════════════
   AUTH
════════════════════════════════════════════ */
/* ── Brute Force Protection ── */
const BF = {
  KEY: 'gp_bf_', MAX_ATTEMPTS: 5, LOCKOUT_MS: 15 * 60 * 1000,
  _key(email){ return this.KEY + btoa(unescape(encodeURIComponent(email.toLowerCase()))); },
  get(email){
    try {
      const raw = localStorage.getItem(this._key(email));
      if(!raw) return {n:0,t:0};
      const d = JSON.parse(raw);
      if(Date.now() - d.t > this.LOCKOUT_MS){ this.reset(email); return {n:0,t:0}; }
      return d;
    } catch { return {n:0,t:0}; }
  },
  record(email){
    const d = this.get(email);
    const next = {n: d.n+1, t: d.n===0 ? Date.now() : d.t};
    try { localStorage.setItem(this._key(email), JSON.stringify(next)); } catch {}
    return next.n;
  },
  reset(email){ try { localStorage.removeItem(this._key(email)); } catch {} },
  isLocked(email){ return this.get(email).n >= this.MAX_ATTEMPTS; },
  minutesLeft(email){
    const d = this.get(email);
    return Math.max(0, Math.ceil((this.LOCKOUT_MS - (Date.now() - d.t)) / 60000));
  }
};

window.doEmailLogin = async () => {
  const err  = document.getElementById('loginErr');
  const btn  = document.getElementById('emailLoginBtn');
  const icon = document.getElementById('emailIcon');
  const spin = document.getElementById('emailSpin');
  const txt  = document.getElementById('emailTxt');
  const em   = document.getElementById('god_email').value.trim();
  const pw   = document.getElementById('god_pass').value;
  err.style.display = 'none';
  if(!em||!pw){ err.textContent='Please enter email and password.'; err.style.display='block'; return; }
  if(BF.isLocked(em)){
    const mins = BF.minutesLeft(em);
    err.textContent = `⏳ Too many failed attempts. Try again in ${mins} minute${mins!==1?'s':''}.`;
    err.style.display='block'; return;
  }
  btn.disabled=true; icon.style.display='none'; spin.style.display='inline-block'; txt.textContent='Signing in…';
  try {
    const cred = await signInWithEmailAndPassword(auth, em, pw);
    BF.reset(em);
    /* Access check is handled by onAuthStateChanged — it verifies SUPER_ADMIN_UID or god_admins */
  } catch(e){
    const wrongCreds=['auth/wrong-password','auth/user-not-found','auth/invalid-credential','auth/invalid-login-credentials'];
    const attempts = wrongCreds.includes(e.code) ? BF.record(em) : BF.get(em).n;
    const remaining = BF.MAX_ATTEMPTS - attempts;
    if(BF.isLocked(em))
      err.textContent = `🔒 Account locked for ${BF.minutesLeft(em)} minutes after ${BF.MAX_ATTEMPTS} failed attempts.`;
    else if(wrongCreds.includes(e.code))
      err.textContent = `❌ Wrong email or password. ${remaining} attempt${remaining!==1?'s':''} remaining.`;
    else if(e.code==='auth/too-many-requests')
      err.textContent = '⏳ Too many requests. Firebase has temporarily blocked this.';
    else if(e.code==='auth/user-disabled')
      err.textContent = '🚫 Account disabled.';
    else
      err.textContent = e.message;
    err.style.display='block';
    btn.disabled=false; icon.style.display='inline-block'; spin.style.display='none'; txt.textContent=t('signIn');
  }
};
window.doGoogleLogin = async () => {
  const err=document.getElementById('loginErr');
  const btn=document.getElementById('googleLoginBtn');
  const txt=document.getElementById('googleTxt');
  err.style.display='none'; btn.disabled=true; txt.textContent='Signing in…';
  try {
    const prov=new GoogleAuthProvider();
    prov.setCustomParameters({prompt:'select_account'});
    await signInWithPopup(auth,prov);
    /* Access check is handled by onAuthStateChanged — it verifies SUPER_ADMIN_UID or god_admins */
  } catch(e){
    if(!['auth/popup-closed-by-user','auth/cancelled-popup-request'].includes(e.code)){
      err.textContent=e.message; err.style.display='block';
    }
    btn.disabled=false; txt.textContent=t('signInGoogle');
  }
};

/* BUG FIX #1: Check app visibility (not loginScreen display value which can be 'flex') */
document.addEventListener('keydown', e => {
  if(e.key === 'Escape'){
    const confirmBox = document.getElementById('confirmBox');
    if(confirmBox?.classList.contains('open')){ window.closeConfirm(); return; }
    const openOverlays = [...document.querySelectorAll('.overlay.open')];
    if(openOverlays.length){ openOverlays[openOverlays.length-1].classList.remove('open'); return; }
    return;
  }
  if(e.key==='Enter'){
    const appEl=document.getElementById('app');
    if(!appEl||appEl.style.display==='none'||appEl.style.display==='') window.doEmailLogin();
  }
});

window.doLogout = (auto=false) => {
  if(auto){ signOut(auth); return; }
  showConfirm('Sign out?','You will be logged out of the admin panel.', async()=>{
    await logAdmin('logout'); await signOut(auth);
  },'warn');
};

let _roleCheckInterval = null;
function startRoleGuard(){
  if(_roleCheckInterval) clearInterval(_roleCheckInterval);
  _roleCheckInterval = setInterval(async () => {
    const user = auth.currentUser;
    if(!user) return;
    try {
      await user.getIdToken(true);
      if(user.uid !== SUPER_ADMIN_UID){
        const snap = await getDoc(doc(db,'god_admins',user.uid));
        if(!snap.exists()||snap.data().active===false){ await signOut(auth); return; }
        CURRENT_ROLE = snap.data().role||'viewer';
        applyRoleUI();
      }
    } catch(e){
      if(e.code==='auth/user-disabled'||e.code==='auth/user-token-expired') await signOut(auth);
    }
  }, 3 * 60 * 1000);
}
function stopRoleGuard(){
  if(_roleCheckInterval){ clearInterval(_roleCheckInterval); _roleCheckInterval=null; }
}

onAuthStateChanged(auth, async user => {
  if(user){
    const allowed = user.uid===SUPER_ADMIN_UID ? true : await (async()=>{
      try{ const s=await getDoc(doc(db,'god_admins',user.uid)); return s.exists()&&s.data().active!==false; }catch{ return false; }
    })();
    if(!allowed){
      await signOut(auth);
      const errEl = document.getElementById('loginErr');
      if(errEl){ errEl.textContent='⛔ ليس لديك صلاحية الدخول على لوحة التحكم.'; errEl.style.display='block'; }
      /* re-enable login buttons */
      const eBtn=document.getElementById('emailLoginBtn'); if(eBtn) eBtn.disabled=false;
      const gBtn=document.getElementById('googleLoginBtn'); if(gBtn) gBtn.disabled=false;
      const eTxt=document.getElementById('emailTxt'); if(eTxt) eTxt.textContent='Sign In';
      const gTxt=document.getElementById('googleTxt'); if(gTxt) gTxt.textContent='Sign in with Google';
      const eIco=document.getElementById('emailIcon'); if(eIco) eIco.style.display='inline-block';
      const eSpin=document.getElementById('emailSpin'); if(eSpin) eSpin.style.display='none';
      return;
    }
    const needs2FA = await check2FA(user);
    if(needs2FA){ show2FAPrompt(user); return; }
    await completeLogin(user);
  } else {
    stopRoleGuard();
    CURRENT_ROLE=null; CURRENT_ADMIN_DATA=null;
    if(user) await signOut(auth);
    document.getElementById('loginScreen').style.display='flex';
    document.getElementById('app').style.display='none';
  }
});

/* ════════════════════════════════════════════
   ADMIN AUDIT LOG
════════════════════════════════════════════ */
async function logAdmin(action, details={}){
  /* Firestore god_audit only allows superadmin writes — skip silently for sub-admins */
  if(!isSuperAdmin()) return;
  try {
    const user = auth.currentUser;
    if(!user) return;
    await addDoc(collection(db,'god_audit'),{
      action, details,
      uid        : user.uid,
      email      : user.email       || null,
      displayName: user.displayName || null,
      userAgent  : navigator.userAgent.substring(0,150),
      ts         : serverTimestamp()
    });
  } catch(e){ console.warn('Audit log failed',e); }
}

/* ════════════════════════════════════════════
   NAVIGATION
════════════════════════════════════════════ */
const pageNames={
  dashboard:'Dashboard', users:'All Users', banned:'Banned Users',
  payments:'Payments', issues:'Issues', logs:'Audit Logs',
  analytics:'Analytics', announcements:'Announcements',
  admins:'Sub-Admin Management',
  settings:'Settings', firebase:'Firebase — سجل النشاط'
};
window.nav = el => {
  document.querySelectorAll('.sb-item').forEach(i=>i.classList.remove('active'));
  el.classList.add('active');
  const pg=el.dataset.page;
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
  document.getElementById('pg-'+pg).classList.add('active');
  document.getElementById('topbarTitle').textContent=pageNames[pg]||pg;
  /* BUG FIX #9: Clear user selection when navigating away */
  if(pg!=='users') clearSelection();
  if(pg!=='banned') clearBannedSelection();
  /* BUG FIX #2: Only close sidebar on mobile */
  if(window.innerWidth<=900) document.getElementById('sidebar').classList.remove('open');
  const loaders={
    dashboard:()=>loadDashboard(),
    users:()=>loadUsers(),banned:()=>loadBanned(),payments:()=>loadPayments(),
    issues:()=>loadIssues(),logs:()=>loadLogs(),analytics:()=>loadAnalytics(),firebase:()=>loadFirebasePage(),
    announcements:()=>loadAnnouncements(),
    admins:()=>loadAdmins(),
    settings:()=>{ load2FAStatus(); }
  };
  loaders[pg]?.();
};

/* ════════════════════════════════════════════
   DATA STORES (in-memory cache)
════════════════════════════════════════════ */
let allUsers=[], allPayments=[], allIssues=[], allLogs=[];

/* ════════════════════════════════════════════
   INIT
════════════════════════════════════════════ */
async function initApp(){
  updatePageNames();
  await loadDashboard();
}

/* ════════════════════════════════════════════
   DASHBOARD
════════════════════════════════════════════ */
async function loadDashboard(){
  try {
    const [uSnap,iSnap,pSnap]=await Promise.all([
      getDocs(collection(db,'users')),
      getDocs(collection(db,'issues')).catch(()=>({docs:[]})),
      getDocs(collection(db,'payments')).catch(()=>({docs:[]}))
    ]);
    RC.add(uSnap.docs.length+iSnap.docs.length+pSnap.docs.length);
    allUsers    = uSnap.docs.map(d=>({id:d.id,...d.data()}));
    allIssues   = iSnap.docs.map(d=>({id:d.id,...d.data()}));
    allPayments = pSnap.docs.map(d=>({id:d.id,...d.data()}));

    const active  = allUsers.filter(isActive);
    const banned  = allUsers.filter(u=>u.banned);
    const open    = allIssues.filter(i=>i.status!=='resolved');
    const revenue = allPayments.filter(p=>p.status==='paid').reduce((s,p)=>s+(+p.amount||0),0);
    const pending = allPayments.filter(p=>p.status==='pending');

    document.getElementById('st-users').textContent   = allUsers.length;
    document.getElementById('st-active').textContent  = active.length;
    document.getElementById('st-revenue').textContent = revenue>0?'EGP '+revenue.toLocaleString():'—';
    document.getElementById('st-issues').textContent  = open.length;

    const bn=banned.length;
    document.getElementById('sbUserCount').textContent    = allUsers.length;
    document.getElementById('sbBannedCount').textContent  = bn;
    document.getElementById('sbBannedCount').style.display= bn>0?'inline':'none';
    document.getElementById('sbIssuesCount').textContent  = open.length;
    document.getElementById('sbIssuesCount').style.display= open.length>0?'inline':'none';
    const payChip=document.getElementById('sbPayPending');
    if(payChip){ payChip.textContent=pending.length; payChip.style.display=pending.length>0?'inline':'none'; }

    // Recent users
    const recent=[...allUsers].sort((a,b)=>(b.createdAt?.toMillis?.()??0)-(a.createdAt?.toMillis?.()??0)).slice(0,8);
    document.getElementById('dash-users').innerHTML=recent.map(u=>`
      <tr>
        <td><div style="display:flex;align-items:center;gap:.55rem;">
          <div class="av" style="width:28px;height:28px;background:${avatarColor(u.email||'')};">${initials(u.displayName||u.email||'?')}</div>
          <div>
            <div style="font-weight:700;font-size:.8rem;">${esc(u.displayName)||'—'}</div>
            <div class="mono dim" style="font-size:.68rem;">${esc(u.email)||''}</div>
          </div>
        </div></td>
        <td><span class="pt-${u.projectType||'other'}" style="font-size:.76rem;font-weight:700;">${ptLabel(u.projectType)}</span></td>
        <td class="mono dim">${fmtDate(u.createdAt)}</td>
        <td>${statusBadge(u)}</td>
      </tr>`).join('')||'<tr><td colspan="4" class="lc">No users yet.</td></tr>';

    // Open issues
    document.getElementById('dash-issues').innerHTML=open.slice(0,6).map(i=>`
      <tr>
        <td style="font-size:.78rem;font-weight:600;">${i.userName||i.userEmail||'Unknown'}</td>
        <td style="font-size:.75rem;color:var(--sub);max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${i.title||i.description||'—'}</td>
        <td>${priorityBadge(i.priority)}</td>
      </tr>`).join('')||'<tr><td colspan="3" class="lc">No open issues 🎉</td></tr>';

    // Breakdown
    const types={};
    allUsers.forEach(u=>{ const tp=u.projectType||'other'; types[tp]=(types[tp]||0)+1; });
    const colors={gym:'var(--accent)',restaurant:'var(--amber)',teacher_crm:'var(--accent2)',
      clinic:'#f472b6',retail:'var(--cyan)',real:'var(--green)',ngo:'var(--red)',
      general_sales:'#10b981',other:'var(--sub)'};
    document.getElementById('dash-breakdown').innerHTML=
      `<div style="display:flex;gap:.6rem;flex-wrap:wrap;">`+
      Object.entries(types).sort((a,b)=>b[1]-a[1]).map(([tp,c])=>`
        <div class="breakdown-chip">
          <div class="breakdown-n" style="color:${colors[tp]||'var(--text)'};">${c}</div>
          <div class="breakdown-l">${ptLabel(tp)}</div>
          <div class="breakdown-bar" style="background:${colors[tp]||'var(--sub)'};width:${Math.max(20,Math.round(c/allUsers.length*100))}%;"></div>
        </div>`).join('')+'</div>';
    document.getElementById('dash-date').textContent=new Date().toLocaleDateString('en-GB',{day:'2-digit',month:'long',year:'numeric'});

  } catch(e){ showToast('Failed to load dashboard: '+e.message,'error'); }
}

/* ════════════════════════════════════════════
   USERS
════════════════════════════════════════════ */
let selectedUsers=new Set();

async function loadUsers(force=false){
  if(!force&&allUsers.length){ renderUsers(allUsers); return; }
  document.getElementById('users-tbody').innerHTML='<tr><td colspan="9" class="lc"><span class="loader"></span></td></tr>';
  try {
    const snap=await getDocs(collection(db,'users'));
    RC.add(snap.docs.length);
    allUsers=snap.docs.map(d=>({id:d.id,...d.data()}));
    selectedUsers.clear(); updateBulkBar();
    renderUsers(allUsers);
  } catch(e){ showToast('Error: '+e.message,'error'); }
}
/* ── Pagination System ── */
const PG = {
  PAGE_SIZE: 50,
  state: { users:{page:1,filtered:[]}, payments:{page:1,filtered:[]}, issues:{page:1,filtered:[]} },
  init(t,d){ this.state[t].filtered=d; this.state[t].page=1; },
  current(t){ const s=this.state[t]; const i=(s.page-1)*this.PAGE_SIZE; return s.filtered.slice(i,i+this.PAGE_SIZE); },
  totalPages(t){ return Math.max(1,Math.ceil(this.state[t].filtered.length/this.PAGE_SIZE)); },
  canPrev(t){ return this.state[t].page>1; },
  canNext(t){ return this.state[t].page<this.totalPages(t); },
  prev(t,fn){ if(!this.canPrev(t))return; this.state[t].page--; fn(this.current(t)); this.renderControls(t,fn); },
  next(t,fn){ if(!this.canNext(t))return; this.state[t].page++; fn(this.current(t)); this.renderControls(t,fn); },
  renderControls(t,fn){
    const el=document.getElementById('pagination-'+t); if(!el)return;
    const s=this.state[t], total=this.totalPages(t);
    const start=(s.page-1)*this.PAGE_SIZE+1, end=Math.min(s.page*this.PAGE_SIZE,s.filtered.length);
    el.innerHTML=`<span class="pg-info">${start}–${end} of ${s.filtered.length.toLocaleString()}</span>
      <button class="btn ghost sm" ${!this.canPrev(t)?'disabled':''} onclick="PG.prev('${t}',_pgFn['${t}'])"><i class="fas fa-chevron-left"></i></button>
      <span class="pg-pages">Page ${s.page} / ${total}</span>
      <button class="btn ghost sm" ${!this.canNext(t)?'disabled':''} onclick="PG.next('${t}',_pgFn['${t}'])"><i class="fas fa-chevron-right"></i></button>`;
  }
};
const _pgFn = {
  users    : d => _renderUsersPage(d),
  payments : d => _renderPaymentsPage(d),
  issues   : d => _renderIssuesPage(d)
};

function skeletonRows(cols,count=6){
  return Array(count).fill(0).map(()=>`<tr class="skeleton-row">${Array(cols).fill(0).map(()=>`<td><div class="skeleton-cell"></div></td>`).join('')}</tr>`).join('');
}

function renderUsers(users){
  document.getElementById('userCount').textContent=users.length+' users';
  PG.init('users',users);
  _renderUsersPage(PG.current('users'));
  PG.renderControls('users',_pgFn.users);
}
function _renderUsersPage(users){
  document.getElementById('users-tbody').innerHTML=users.map(u=>`
    <tr>
      <td><input type="checkbox" class="chk user-chk" value="${u.id}" onchange="toggleUserSelect('${u.id}',this.checked)"></td>
      <td><div style="display:flex;align-items:center;gap:.55rem;">
        <div class="av" style="width:30px;height:30px;background:${avatarColor(u.email||'')}">${initials(u.displayName||u.email||'?')}</div>
        <div>
          <div style="font-weight:700;font-size:.8rem;">${esc(u.displayName)||'—'}</div>
          <div class="mono dim" style="font-size:.68rem;">${esc(u.email)||''}</div>
        </div>
      </div></td>
      <td><span class="pt-${u.projectType||'other'}" style="font-size:.76rem;font-weight:700;">${ptLabel(u.projectType)}</span></td>
      <td>${planBadge(u.plan)}</td>
      <td class="mono dim">${u.phone||'—'}</td>
      <td class="mono dim">${fmtDate(u.createdAt)}</td>
      <td class="mono dim">${fmtDate(u.lastLogin||u.lastSeen)}</td>
      <td>${statusBadge(u)}</td>
      <td><div style="display:flex;gap:.25rem;">
        <button class="btn ghost sm" title="Details" onclick='showUserDetail("${u.id}")'><i class="fas fa-eye"></i></button>
        <button class="btn ghost sm" title="Subscription" onclick='openExtModal("${u.id}")'><i class="fas fa-calendar-plus"></i></button>
        ${isActive(u)
          ?`<button class="btn danger sm" title="Ban" onclick='banUser("${u.id}","${esc(u.displayName||u.email||'')}")'><i class="fas fa-ban"></i></button>`
          :u.deleted
            ?`<button class="btn ghost sm" title="Deleted" disabled><i class="fas fa-trash"></i></button>`
            :`<button class="btn success sm" title="Unban" onclick='unbanUser("${u.id}","${esc(u.displayName||u.email||'')}")'><i class="fas fa-rotate-left"></i></button>`}
        <button class="btn danger sm" title="Delete" onclick='deleteUser("${u.id}","${esc(u.displayName||u.email||'')}")'><i class="fas fa-trash"></i></button>
      </div></td>
    </tr>`).join('')||'<tr><td colspan="9"><div class="empty-state"><div class="empty-icon"><i class="fas fa-users-slash"></i></div><p>No users found</p></div></td></tr>';
}
/* ── Filter State Persistence ── */
const FilterStore = {
  save(page,data){ try{ sessionStorage.setItem('gp_f_'+page,JSON.stringify(data)); }catch{} },
  load(page){ try{ const r=sessionStorage.getItem('gp_f_'+page); return r?JSON.parse(r):null; }catch{ return null; } },
  restore(page){
    const d=this.load(page); if(!d) return;
    Object.entries(d).forEach(([id,val])=>{ const el=document.getElementById(id); if(el) el.value=val; });
  }
};

/* ── Column Sort ── */
const TableSort = {
  state: {},
  toggle(table,field,renderFn){
    const key=table+'.'+field;
    const next=this.state[key]==='asc'?'desc':'asc';
    this.state[key]=next;
    document.querySelectorAll('[data-sort-table="'+table+'"]').forEach(h=>{
      const icon=h.querySelector('.sort-icon'); if(!icon) return;
      if(h.dataset.sortField===field){ icon.className='sort-icon fas fa-sort-'+(next==='asc'?'up':'down'); h.classList.add('sort-active'); }
      else { icon.className='sort-icon fas fa-sort'; h.classList.remove('sort-active'); }
    });
    renderFn(field,next);
  }
};
window.sortUsers = field => TableSort.toggle('users',field,(f,dir)=>{
  renderUsers([...allUsers].sort((a,b)=>{
    let va=a[f],vb=b[f];
    if(f==='createdAt'||f==='lastLogin'){ va=va?.toMillis?.()??0; vb=vb?.toMillis?.()??0; }
    if(typeof va==='string') va=va.toLowerCase();
    if(typeof vb==='string') vb=vb.toLowerCase();
    return va<vb?(dir==='asc'?-1:1):va>vb?(dir==='asc'?1:-1):0;
  }));
});
window.sortPayments = field => TableSort.toggle('payments',field,(f,dir)=>{
  renderPayments([...allPayments].sort((a,b)=>{
    let va=a[f],vb=b[f];
    if(f==='createdAt'){ va=va?.toMillis?.()??0; vb=vb?.toMillis?.()??0; }
    if(f==='amount'){ va=+va||0; vb=+vb||0; }
    if(typeof va==='string') va=va.toLowerCase();
    if(typeof vb==='string') vb=vb.toLowerCase();
    return va<vb?(dir==='asc'?-1:1):va>vb?(dir==='asc'?1:-1):0;
  }));
});
window.sortIssues = field => TableSort.toggle('issues',field,(f,dir)=>{
  const po={high:3,medium:2,low:1};
  renderIssues([...allIssues].sort((a,b)=>{
    let va=a[f],vb=b[f];
    if(f==='createdAt'){ va=va?.toMillis?.()??0; vb=vb?.toMillis?.()??0; }
    if(f==='priority'){ va=po[va]||0; vb=po[vb]||0; }
    if(typeof va==='string') va=va.toLowerCase();
    if(typeof vb==='string') vb=vb.toLowerCase();
    return va<vb?(dir==='asc'?-1:1):va>vb?(dir==='asc'?1:-1):0;
  }));
});

window.filterUsers = () => {
  const q =document.getElementById('userSearch').value.toLowerCase();
  const tp=document.getElementById('userTypeFilter').value;
  const pl=document.getElementById('userPlanFilter').value;
  const st=document.getElementById('userStatusFilter').value;
  FilterStore.save('users',{userSearch:q,userTypeFilter:tp,userPlanFilter:pl,userStatusFilter:st});
  renderUsers(allUsers.filter(u=>{
    const m=!q||(u.displayName||'').toLowerCase().includes(q)||(u.email||'').toLowerCase().includes(q)||(u.phone||'').includes(q);
    const t2=!tp||u.projectType===tp;
    const p=!pl||u.plan===pl;
    const s=!st||(st==='active'&&isActive(u))||(st==='banned'&&u.banned)||(st==='inactive'&&u.active===false&&!u.banned&&!u.deleted);
    return m&&t2&&p&&s;
  }));
};
window.showUserDetail = id => {
  const u=allUsers.find(x=>x.id===id)||{};
  document.getElementById('userModalBody').innerHTML=`
    <div style="display:flex;align-items:center;gap:1rem;margin-bottom:1.25rem;padding-bottom:1rem;border-bottom:1px solid var(--border);">
      <div class="av" style="width:56px;height:56px;border-radius:13px;font-size:1.2rem;background:${avatarColor(u.email||'')};">${initials(u.displayName||u.email||'?')}</div>
      <div>
        <div style="font-size:1rem;font-weight:800;">${esc(u.displayName)||'Unknown'}</div>
        <div class="mono dim" style="font-size:.72rem;">${u.email||'—'}</div>
        <div style="margin-top:.3rem;display:flex;gap:.4rem;">${statusBadge(u)} ${planBadge(u.plan)}</div>
      </div>
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:.85rem;">
      ${field('UID',u.id)}
      ${field('Business Type',ptLabel(u.projectType))}
      ${field('Phone',u.phone)}
      ${field('Role',u.role||'User')}
      ${field('Registered',fmtDatetime(u.createdAt))}
      ${field('Last Login',fmtDatetime(u.lastLogin||u.lastSeen))}
      ${field('Trial Ends',fmtDate(u.trialEnds))}
      ${field('Subscription',fmtDate(u.subscriptionEnds))}
      ${u.gymOwnerId?field('Gym Owner ID',u.gymOwnerId):''}
      ${u.crmOwnerId?field('CRM Owner ID',u.crmOwnerId):''}
      ${u.adminNote?field('Admin Note',u.adminNote):''}
    </div>
    ${u.banReason?`<div style="margin-top:1rem;padding:.75rem;background:rgba(255,64,96,.07);border:1px solid rgba(255,64,96,.2);border-radius:8px;font-size:.8rem;color:var(--red);"><i class="fas fa-ban" style="margin-right:.4rem;"></i><strong>Ban reason:</strong> ${esc(u.banReason)}</div>`:''}`;
  document.getElementById('userModalFoot').innerHTML=`
    <button class="btn ghost sm" onclick='openExtModal("${u.id}");closeModal("userModal")'><i class="fas fa-calendar-plus"></i> Subscription</button>
    ${isActive(u)
      ?`<button class="btn danger sm" onclick='closeModal("userModal");banUser("${u.id}","${esc(u.displayName||u.email||'')}")'><i class="fas fa-ban"></i> Ban</button>`
      :u.deleted
        ?`<button class="btn ghost sm" disabled title="User is deleted"><i class="fas fa-trash"></i> Deleted</button>`
        :`<button class="btn success sm" onclick='closeModal("userModal");unbanUser("${u.id}","${esc(u.displayName||u.email||'')}")'><i class="fas fa-rotate-left"></i> Unban</button>`}
    <button class="btn danger sm" onclick='closeModal("userModal");deleteUser("${u.id}","${esc(u.displayName||u.email||'')}")'><i class="fas fa-trash"></i> Delete</button>
    <button class="btn ghost sm" onclick="closeModal('userModal')" style="margin-left:auto;">Close</button>`;
  openModal('userModal');
};

window.banUser = (uid,name) => {
  if(!guardWrite('ban users')) return;
  document.getElementById('banUserId').value   = uid;
  document.getElementById('banUserName').value  = name;
  document.getElementById('banUserDisplay').textContent = name;
  document.getElementById('banReasonInput').value='';
  document.querySelectorAll('.reason-chip').forEach(c=>c.classList.remove('selected'));
  openModal('banModal');
};
window.selectReason = (el,val) => {
  document.querySelectorAll('.reason-chip').forEach(c=>c.classList.remove('selected'));
  el.classList.add('selected');
  document.getElementById('banReasonInput').value=val;
};
window.confirmBan = async () => {
  const uid   =document.getElementById('banUserId').value;
  const name  =document.getElementById('banUserName').value;
  const reason=document.getElementById('banReasonInput').value.trim()||'Violation of terms';
  closeModal('banModal');
  try {
    await updateDoc(doc(db,'users',uid),{banned:true,active:false,banReason:reason,bannedAt:serverTimestamp()});
    await logAdmin('ban',{targetUid:uid,targetName:name,reason});
    showToast(`${name} has been banned.`,'warn');
    loadUsers(true); loadDashboard();
  } catch(e){ showToast(e.message,'error'); }
};
window.unbanUser = (uid,name) => {
  if(!guardWrite('unban users')) return;
  showConfirm(`Restore "${name}"?`,'The user will regain full access.',async()=>{
    try {
      const snap = await getDoc(doc(db,'users',uid));
      const wasDel = snap.exists() && snap.data().deleted === true;
      await updateDoc(doc(db,'users',uid),{banned:false,active:!wasDel,banReason:null,bannedAt:null});
      await logAdmin('unban',{targetUid:uid,targetName:name});
      showToast(`${name} has been restored.`);
      loadUsers(true); loadDashboard();
    } catch(e){
      console.error('unbanUser:',e);
      showToast(e.message||'Restore failed.','error');
    }
  },'warn');
};
/* ── Undo Manager ── */
const UndoManager = {
  _pending: null, DELAY_MS: 5000,
  schedule(label, executeFn){
    if(this._pending){ clearTimeout(this._pending.timer); this._pending.execute(); }
    let executed=false;
    const timer=setTimeout(()=>{ executed=true; this._pending=null; executeFn(); }, this.DELAY_MS);
    this._pending={timer, execute:()=>{ if(!executed){ executed=true; executeFn(); } }};
    this._showBar(label, ()=>{
      if(!executed){ clearTimeout(timer); this._pending=null; showToast('Undo successful.','info'); }
    });
  },
  _showBar(label, undoFn){
    document.getElementById('undoBar')?.remove();
    const bar=document.createElement('div'); bar.id='undoBar';
    bar.style.cssText='position:fixed;bottom:1.5rem;left:50%;transform:translateX(-50%);background:var(--card2);border:1px solid var(--border);padding:.6rem 1.25rem;border-radius:40px;display:flex;align-items:center;gap:1rem;font-size:.82rem;z-index:10000;box-shadow:0 4px 20px rgba(0,0,0,.3);animation:toastIn .3s ease;';
    bar.innerHTML=`<i class="fas fa-trash-can" style="color:var(--red);"></i><span>${label}</span><div style="width:60px;height:3px;background:var(--border);border-radius:2px;overflow:hidden;"><div id="undoPF" style="height:100%;background:var(--accent);width:100%;transition:width ${this.DELAY_MS}ms linear;"></div></div><button class="btn accent sm" id="undoBtn" style="padding:.2rem .75rem;"><i class="fas fa-rotate-left"></i> Undo</button>`;
    document.body.appendChild(bar);
    document.getElementById('undoBtn').onclick=()=>{ undoFn(); bar.remove(); };
    requestAnimationFrame(()=>requestAnimationFrame(()=>{ const f=document.getElementById('undoPF'); if(f) f.style.width='0%'; }));
    setTimeout(()=>bar.remove(), this.DELAY_MS+400);
  }
};

window.deleteUser = (uid,name) => {
  if(!guardWrite('delete users')) return;
  showConfirm(`Delete "${name}"?`,'This will permanently mark the user as deleted.',()=>{
    UndoManager.schedule(`"${name}" deleted`, async()=>{
      await updateDoc(doc(db,'users',uid),{deleted:true,active:false,deletedAt:serverTimestamp()});
      await logAdmin('delete_user',{targetUid:uid,targetName:name});
      allUsers=allUsers.filter(u=>u.id!==uid);
      renderUsers(allUsers);
      showToast(`${name} deleted.`,'warn');
      loadDashboard();
    });
  });
};

/* BULK ACTIONS */
window.toggleUserSelect = (id,checked) => {
  checked?selectedUsers.add(id):selectedUsers.delete(id); updateBulkBar();
};
window.toggleSelectAll = checked => {
  document.querySelectorAll('.user-chk').forEach(c=>{
    c.checked=checked; checked?selectedUsers.add(c.value):selectedUsers.delete(c.value);
  }); updateBulkBar();
};
function updateBulkBar(){
  const bar=document.getElementById('bulkBar');
  const n=selectedUsers.size;
  bar.classList.toggle('visible',n>0);
  document.getElementById('bulkCount').textContent=n+' selected';
}
window.clearSelection = () => {
  selectedUsers.clear();
  document.querySelectorAll('.user-chk,.chk#selectAll').forEach(c=>c.checked=false);
  updateBulkBar();
};
async function bulkWithProgress(items,label,opFn,doneFn){
  const total=items.length; if(!total) return;
  let ov=document.getElementById('bulkPO');
  if(!ov){ ov=document.createElement('div'); ov.id='bulkPO'; ov.style.cssText='position:fixed;inset:0;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;z-index:10000;backdrop-filter:blur(4px);'; ov.innerHTML=`<div style="background:var(--card);border-radius:16px;padding:2rem;min-width:320px;text-align:center;border:1px solid var(--border);"><div style="font-size:.9rem;font-weight:600;margin-bottom:1rem;" id="bulkPL">${label}…</div><div style="background:var(--border);border-radius:8px;height:8px;overflow:hidden;"><div id="bulkPF" style="height:100%;background:var(--accent);width:0%;transition:width .2s;"></div></div><div style="margin-top:.75rem;font-size:.8rem;color:var(--sub);" id="bulkPC">0 / ${total}</div></div>`; document.body.appendChild(ov); }
  const fill=document.getElementById('bulkPF'), cnt=document.getElementById('bulkPC');
  let done=0;
  for(let i=0;i<items.length;i+=5){
    await Promise.all(items.slice(i,i+5).map(item=>opFn(item).catch(console.warn)));
    done=Math.min(done+5,total);
    if(fill) fill.style.width=Math.round(done/total*100)+'%';
    if(cnt) cnt.textContent=done+' / '+total;
    await new Promise(r=>setTimeout(r,50));
  }
  ov.remove(); doneFn(done);
}

window.bulkBan = () => {
  if(!guardWrite('bulk ban')) return;
  if(!selectedUsers.size){ showToast('No users selected.','warn'); return; }
  showConfirm(`Ban ${selectedUsers.size} users?`,'All selected users will be banned.',async()=>{
    const ids=[...selectedUsers];
    await bulkWithProgress(ids,`Banning ${ids.length} users`,
      async id=>updateDoc(doc(db,'users',id),{banned:true,active:false,banReason:'Bulk ban by admin',bannedAt:serverTimestamp()}),
      done=>{ showToast(`${done} users banned.`,'warn'); logAdmin('bulk_ban',{count:done}); clearSelection(); loadUsers(true); loadDashboard(); }
    );
  });
};
window.bulkDelete = () => {
  if(!guardWrite('bulk delete')) return;
  if(!selectedUsers.size){ showToast('No users selected.','warn'); return; }
  showConfirm(`Delete ${selectedUsers.size} users?`,'All selected users will be marked as deleted.',async()=>{
    const ids=[...selectedUsers];
    await bulkWithProgress(ids,`Deleting ${ids.length} users`,
      async id=>updateDoc(doc(db,'users',id),{deleted:true,active:false,deletedAt:serverTimestamp()}),
      done=>{ showToast(`${done} users deleted.`,'warn'); logAdmin('bulk_delete',{count:done}); clearSelection(); loadUsers(true); loadDashboard(); }
    );
  });
};

/* EXTEND SUBSCRIPTION */
window.openExtModal = uid => {
  document.getElementById('extUserId').value=uid;
  document.getElementById('extPlan').value='';
  document.getElementById('extDate').value='';
  document.getElementById('extNote').value='';
  const d=new Date(); d.setMonth(d.getMonth()+1);
  document.getElementById('extDate').value=d.toISOString().slice(0,10);
  openModal('extModal');
};
window.saveSubscription = async () => {
  if(!guardWrite('update subscription')) return;
  const uid =document.getElementById('extUserId').value;
  const plan=document.getElementById('extPlan').value;
  const date=document.getElementById('extDate').value;
  const note=document.getElementById('extNote').value;
  if(!uid) return;
  const upd={updatedAt:serverTimestamp()};
  if(plan) upd.plan=plan;
  if(date) upd.subscriptionEnds=new Date(date);
  if(note) upd.adminNote=note;
  try {
    await updateDoc(doc(db,'users',uid),upd);
    await logAdmin('extend_sub',{targetUid:uid,plan,date,note});
    showToast('Subscription updated successfully.');
    closeModal('extModal'); loadUsers(true);
  } catch(e){ showToast(e.message,'error'); }
};

/* CSV EXPORT */
window.exportUsersCSV = () => {
  if(!allUsers.length){ showToast('Load users first.','warn'); return; }
  const rows=[['ID','Name','Email','Phone','Type','Plan','Status','Registered']];
  allUsers.forEach(u=>rows.push([u.id,u.displayName||'',u.email||'',u.phone||'',u.projectType||'',u.plan||'',isActive(u)?'Active':u.banned?'Banned':'Inactive',fmtDate(u.createdAt)]));
  downloadCSV(rows,'users_export.csv');
};
window.exportPaymentsCSV = () => {
  if(!allPayments.length){ showToast('Load payments first.','warn'); return; }
  const rows=[['ID','User','Email','Amount','Method','Plan','Status','Date']];
  allPayments.forEach(p=>rows.push([p.id,p.userName||'',p.userEmail||'',p.amount||'',p.method||'',p.plan||'',p.status||'',fmtDate(p.createdAt)]));
  downloadCSV(rows,'payments_export.csv');
};
function downloadCSV(rows,filename){
  const csv=rows.map(r=>r.map(c=>`"${String(c).replace(/"/g,'""')}"`).join(',')).join('\n');
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));
  a.download=filename; a.click(); showToast('CSV downloaded.');
}

/* ════════════════════════════════════════════
   BANNED USERS
════════════════════════════════════════════ */
/* ════════════════════════════════════════════
   BANNED — multi-select
════════════════════════════════════════════ */
let selectedBanned = new Set();

async function loadBanned(force=false){
  if(!force&&allUsers.length){ renderBanned(); return; }
  document.getElementById('banned-tbody').innerHTML='<tr><td colspan="6" class="lc"><span class="loader"></span></td></tr>';
  if(force || !allUsers.length) await loadUsers(force);
  clearBannedSelection();
  renderBanned();
}
function renderBanned(){
  const banned=allUsers.filter(u=>u.banned===true);
  document.getElementById('bannedCount').textContent=banned.length+' users';
  document.getElementById('banned-tbody').innerHTML=banned.map(u=>`
    <tr>
      <td><input type="checkbox" class="chk banned-chk" value="${u.id}" onchange="toggleBannedSelect('${u.id}',this.checked)"></td>
      <td><div style="display:flex;align-items:center;gap:.55rem;">
        <div class="av" style="width:28px;height:28px;background:${avatarColor(u.email||'')};"> ${initials(u.email||'?')}</div>
        <div><div style="font-weight:700;font-size:.8rem;">${esc(u.displayName)||'—'}</div>
        <div class="mono dim" style="font-size:.68rem;">${esc(u.email)||''}</div></div>
      </div></td>
      <td><span class="pt-${u.projectType||'other'}" style="font-size:.76rem;font-weight:700;">${ptLabel(u.projectType)}</span></td>
      <td class="mono dim">${fmtDate(u.bannedAt||u.createdAt)}</td>
      <td style="font-size:.76rem;color:var(--sub);">${u.deleted?'<span class="badge bg-red">Deleted</span>':esc(u.banReason)||'—'}</td>
      <td><button class="btn success sm" onclick='unbanUser("${u.id}","${esc(u.displayName||u.email||'')}")'><i class="fas fa-rotate-left"></i> Restore</button></td>
    </tr>`).join('')||'<tr><td colspan="6"><div class="empty"><i class="fas fa-circle-check"></i><p>No banned users 🎉</p></div></td></tr>';
}

window.toggleBannedSelect = (id, checked) => {
  checked ? selectedBanned.add(id) : selectedBanned.delete(id);
  updateBannedBulkBar();
};
window.toggleSelectAllBanned = checked => {
  document.querySelectorAll('.banned-chk').forEach(c => {
    c.checked = checked;
    checked ? selectedBanned.add(c.value) : selectedBanned.delete(c.value);
  });
  updateBannedBulkBar();
};
function updateBannedBulkBar(){
  const bar   = document.getElementById('bannedBulkBar');
  const n     = selectedBanned.size;
  bar.classList.toggle('visible', n > 0);
  document.getElementById('bannedBulkCount').textContent = n + ' selected';
  const allChk = document.getElementById('bannedSelectAll');
  const total  = document.querySelectorAll('.banned-chk').length;
  if(allChk){ allChk.indeterminate = n > 0 && n < total; allChk.checked = total > 0 && n === total; }
}
window.clearBannedSelection = () => {
  selectedBanned.clear();
  document.querySelectorAll('.banned-chk').forEach(c => c.checked = false);
  const allChk = document.getElementById('bannedSelectAll');
  if(allChk){ allChk.checked = false; allChk.indeterminate = false; }
  updateBannedBulkBar();
};
window.bulkUnban = () => {
  if(!guardWrite('bulk unban')) return;
  if(!selectedBanned.size) return;
  showConfirm(
    `Restore ${selectedBanned.size} users?`,
    'All selected users will be unbanned and regain full access.',
    async () => {
      const batch = writeBatch(db);
      for(const uid of selectedBanned)
        batch.update(doc(db,'users',uid),{banned:false,active:true,banReason:null,bannedAt:null});
      await batch.commit();
      await logAdmin('bulk_unban',{count:selectedBanned.size,uids:[...selectedBanned]});
      showToast(`${selectedBanned.size} users restored.`);
      clearBannedSelection();
      loadBanned(true); loadDashboard();
    },'warn'
  );
};

/* ════════════════════════════════════════════
   RESTORE ALL BANNED — ضغطة واحدة تُعيد الكل
════════════════════════════════════════════ */
window.restoreAllBanned = () => {
  if(!guardWrite('restore all banned')) return;
  /* جمع كل الـ banned users من allUsers */
  const banned = allUsers.filter(u => u.banned === true);

  if(!banned.length){
    showToast('No banned users found.', 'warn');
    return;
  }

  /* استخدام نفس showConfirm بالضبط زي bulkUnban */
  showConfirm(
    `Restore ALL ${banned.length} banned users?`,
    `All ${banned.length} accounts will regain full access.`,
    async () => {
      const btn = document.getElementById('restoreAllBtn');
      if(btn){ btn.disabled = true; btn.innerHTML = '<span class="loader"></span> Restoring…'; }

      try {
        /* نفس pattern bulkUnban — batch واحد (500 limit safe for typical usage) */
        const CHUNK = 500;
        for(let i = 0; i < banned.length; i += CHUNK){
          const batch = writeBatch(db);
          banned.slice(i, i + CHUNK).forEach(u =>
            batch.update(doc(db,'users',u.id),{
              banned:false, active:true, banReason:null, bannedAt:null
            })
          );
          await batch.commit();
        }

        await logAdmin('restore_all_banned',{count:banned.length,uids:banned.map(u=>u.id)});
        showToast(`${banned.length} users restored.`);
        clearBannedSelection();
        loadBanned(true);
        loadDashboard();
      } catch(e){
        console.error('restoreAllBanned:', e);
        showToast(e.message||'Error restoring users.','error');
      } finally {
        if(btn){ btn.disabled=false; btn.innerHTML='<i class="fas fa-rotate-left"></i> Restore All'; }
      }
    },
    'warn'
  );
};

/* ════════════════════════════════════════════
   PAYMENTS
════════════════════════════════════════════ */
async function loadPayments(force=false){
  if(!force&&allPayments.length){ renderPayments(allPayments); return; }
  document.getElementById('pay-tbody').innerHTML='<tr><td colspan="7" class="lc"><span class="loader"></span></td></tr>';
  try {
    const snap=await getDocs(collection(db,'payments'));
    RC.add(snap.docs.length);
    allPayments=snap.docs.map(d=>({id:d.id,...d.data()}));
    renderPayments(allPayments);
  } catch(e){ allPayments=[]; renderPayments([]); showToast('Payments not found or empty.','warn'); }
}
function renderPayments(pays){
  const paid   =pays.filter(p=>p.status==='paid');
  const pending=pays.filter(p=>p.status==='pending');
  const failed =pays.filter(p=>p.status==='failed');
  const total  =paid.reduce((s,p)=>s+(+p.amount||0),0);
  document.getElementById('pay-total').textContent  =total>0?'EGP '+total.toLocaleString():'EGP 0';
  document.getElementById('pay-pending').textContent=pending.length;
  document.getElementById('pay-failed').textContent =failed.length;
  const chip=document.getElementById('sbPayPending');
  if(chip){ chip.textContent=pending.length; chip.style.display=pending.length>0?'inline':'none'; }
  PG.init('payments',pays);
  _renderPaymentsPage(PG.current('payments'));
  PG.renderControls('payments',_pgFn.payments);
}
function _renderPaymentsPage(pays){
  document.getElementById('pay-tbody').innerHTML=pays.map(p=>`
    <tr>
      <td style="font-weight:600;font-size:.8rem;">${p.userName||p.userEmail||'—'}</td>
      <td class="mono" style="font-weight:700;color:var(--green);">EGP ${(+p.amount||0).toFixed(0)}</td>
      <td class="mono dim">${p.method||'—'}</td>
      <td class="mono dim">${fmtDate(p.createdAt||p.date)}</td>
      <td>${planBadge(p.plan)}</td>
      <td>${payStatusBadge(p.status)}</td>
      <td><div style="display:flex;gap:.25rem;">
        <button class="btn ghost sm" onclick='showPayDetail("${p.id}")'><i class="fas fa-eye"></i></button>
        ${p.status!=='paid'?`<button class="btn success sm" onclick='updatePayStatus("${p.id}","paid")'><i class="fas fa-check"></i></button>`:''}
        ${p.status==='paid'?`<button class="btn warn sm" onclick='updatePayStatus("${p.id}","refunded")'><i class="fas fa-rotate-left"></i></button>`:''}
      </div></td>
    </tr>`).join('')||'<tr><td colspan="7"><div class="empty-state"><div class="empty-icon"><i class="fas fa-receipt"></i></div><p>No payments found</p></div></td></tr>';
}
function payStatusBadge(s){
  const m={paid:'bg-green',pending:'bg-amber',failed:'bg-red',refunded:'bg-gray'};
  return `<span class="badge ${m[s]||'bg-gray'}">${s||'—'}</span>`;
}
window.filterPayments = () => {
  const q =document.getElementById('paySearch').value.toLowerCase();
  const st=document.getElementById('payStatusFilter').value;
  const mo=document.getElementById('payMonthFilter').value;
  renderPayments(allPayments.filter(p=>{
    const m=!q||(p.userName||'').toLowerCase().includes(q)||String(p.amount).includes(q);
    const s=!st||p.status===st;
    let dm=true;
    if(mo&&p.createdAt){ const d=p.createdAt.toDate?p.createdAt.toDate():new Date(p.createdAt); dm=d.toISOString().slice(0,7)===mo; }
    return m&&s&&dm;
  }));
};
window.showPayDetail = id => {
  const p=allPayments.find(x=>x.id===id)||{};
  document.getElementById('payModalBody').innerHTML=`
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:.85rem;">
      ${field('Payment ID',p.id)}  ${field('Amount','EGP '+(+p.amount||0).toFixed(0))}
      ${field('User',p.userName||p.userEmail||'—')} ${field('Method',p.method||'—')}
      ${field('Plan',p.plan||'—')} ${field('Status',p.status||'—')}
      ${field('Date',fmtDatetime(p.createdAt||p.date))} ${field('Reference',p.reference||p.txId||'—')}
    </div>`;
  document.getElementById('payModalFoot').innerHTML=`
    <button class="btn success sm" onclick='updatePayStatus("${p.id}","paid");closeModal("payModal")'><i class="fas fa-check"></i> Paid</button>
    <button class="btn warn sm" onclick='updatePayStatus("${p.id}","pending");closeModal("payModal")'><i class="fas fa-clock"></i> Pending</button>
    <button class="btn danger sm" onclick='updatePayStatus("${p.id}","failed");closeModal("payModal")'><i class="fas fa-xmark"></i> Failed</button>
    <button class="btn ghost sm" onclick='updatePayStatus("${p.id}","refunded");closeModal("payModal")'><i class="fas fa-rotate-left"></i> Refunded</button>
    <button class="btn ghost sm" onclick="closeModal('payModal')" style="margin-left:auto;">Close</button>`;
  openModal('payModal');
};
window.updatePayStatus = async (id,status) => {
  if(!guardWrite('update payment status')) return;
  try {
    await updateDoc(doc(db,'payments',id),{status,updatedAt:serverTimestamp()});
    await logAdmin('payment_update',{paymentId:id,newStatus:status});
    showToast(`Payment marked as ${status}.`); loadPayments(true);
  } catch(e){ showToast(e.message,'error'); }
};

/* ════════════════════════════════════════════
   ISSUES
════════════════════════════════════════════ */
async function loadIssues(force=false){
  if(!force&&allIssues.length){ renderIssues(allIssues); return; }
  document.getElementById('issues-tbody').innerHTML='<tr><td colspan="7" class="lc"><span class="loader"></span></td></tr>';
  try {
    const snap=await getDocs(collection(db,'issues'));
    RC.add(snap.docs.length);
    allIssues=snap.docs.map(d=>({id:d.id,...d.data()}));
    renderIssues(allIssues);
  } catch(e){ allIssues=[]; renderIssues([]); showToast('Issues not found or empty.','warn'); }
}
function renderIssues(issues){
  const open=issues.filter(i=>i.status!=='resolved').length;
  document.getElementById('issueCount').textContent=issues.length+' issues';
  document.getElementById('sbIssuesCount').textContent=open;
  document.getElementById('sbIssuesCount').style.display=open>0?'inline':'none';
  PG.init('issues',issues);
  _renderIssuesPage(PG.current('issues'));
  PG.renderControls('issues',_pgFn.issues);
}
function _renderIssuesPage(issues){
  document.getElementById('issues-tbody').innerHTML=issues.map(is=>`
    <tr>
      <td style="font-weight:600;font-size:.8rem;">${is.userName||is.userEmail||'Unknown'}</td>
      <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:.78rem;color:var(--sub);">${is.title||is.description||'—'}</td>
      <td class="mono dim" style="font-size:.72rem;">${is.type||is.category||'General'}</td>
      <td class="mono dim">${fmtDate(is.createdAt)}</td>
      <td>${priorityBadge(is.priority)}</td>
      <td>${issueStatusBadge(is.status)}</td>
      <td>${assignBadge(is)}</td>
      <td><div style="display:flex;gap:.25rem;">
        <button class="btn ghost sm" onclick='showIssueDetail("${is.id}")'><i class="fas fa-eye"></i></button>
        <button class="btn ghost sm" title="Assign" onclick='openAssignModal("${is.id}")'><i class="fas fa-user-plus"></i></button>
        ${is.status!=='resolved'?`<button class="btn success sm" onclick='resolveIssue("${is.id}")'><i class="fas fa-check"></i></button>`:''}
        ${is.status==='open'?`<button class="btn warn sm" onclick='progressIssue("${is.id}")'><i class="fas fa-spinner"></i></button>`:''}
      </div></td>
    </tr>`).join('')||'<tr><td colspan="8"><div class="empty-state"><div class="empty-icon"><i class="fas fa-circle-check"></i></div><p>No issues 🎉</p><small>All clear!</small></div></td></tr>';
}
function issueStatusBadge(s){
  const m={open:'bg-red',in_progress:'bg-amber',resolved:'bg-green'};
  return `<span class="badge ${m[s]||'bg-gray'}">${(s||'open').replace('_',' ')}</span>`;
}
function priorityBadge(p){
  if(p==='high')   return '<span class="badge bg-red">High</span>';
  if(p==='medium') return '<span class="badge bg-amber">Medium</span>';
  return '<span class="badge bg-gray">Low</span>';
}
window.filterIssues = () => {
  const q =document.getElementById('issueSearch').value.toLowerCase();
  const st=document.getElementById('issueStatusFilter').value;
  const pr=document.getElementById('issuePriorityFilter').value;
  renderIssues(allIssues.filter(i=>{
    const m=!q||(i.title||i.description||'').toLowerCase().includes(q)||(i.userName||'').toLowerCase().includes(q);
    return m&&(!st||i.status===st)&&(!pr||i.priority===pr);
  }));
};
window.showIssueDetail = id => {
  const is=allIssues.find(x=>x.id===id)||{};
  document.getElementById('issueModalBody').innerHTML=`
    <div style="padding:.85rem;background:rgba(255,255,255,.025);border:1px solid var(--border);border-radius:9px;margin-bottom:1rem;">
      <div class="mono dim" style="font-size:.62rem;margin-bottom:.4rem;font-weight:700;">ISSUE</div>
      <div style="font-size:.85rem;line-height:1.6;">${is.title||is.description||'No description'}</div>
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:.85rem;margin-bottom:1rem;">
      ${field('Reporter',is.userName||is.userEmail||'—')}
      ${field('User ID',is.userId||'—')}
      ${field('Type',is.type||is.category||'General')}
      ${field('Priority',is.priority||'low')}
      ${field('Status',is.status||'open')}
      ${field('Created',fmtDatetime(is.createdAt))}
    </div>
    ${is.adminReply?`<div style="padding:.85rem;background:rgba(92,138,255,.07);border:1px solid rgba(92,138,255,.2);border-radius:9px;margin-bottom:1rem;"><div class="mono dim" style="font-size:.62rem;margin-bottom:.4rem;font-weight:700;">ADMIN REPLY</div><div style="font-size:.82rem;">${is.adminReply}</div></div>`:''}
    <label class="lbl">Reply to User</label>
    <textarea class="inp ta" id="issueReplyTxt" rows="3" placeholder="Type your reply…" style="margin-bottom:.75rem;">${is.adminReply||''}</textarea>`;
  document.getElementById('issueModalFoot').innerHTML=`
    <button class="btn accent sm" onclick='sendIssueReply("${is.id}")'><i class="fas fa-paper-plane"></i> Send Reply</button>
    <button class="btn success sm" onclick='resolveIssue("${is.id}");closeModal("issueModal")'><i class="fas fa-check"></i> Resolve</button>
    <button class="btn warn sm" onclick='progressIssue("${is.id}");closeModal("issueModal")'><i class="fas fa-spinner"></i> In Progress</button>
    <button class="btn ghost sm" onclick="closeModal('issueModal')" style="margin-left:auto;">Close</button>`;
  openModal('issueModal');
};
window.sendIssueReply = async id => {
  if(!guardWrite('reply to issues')) return;
  const txt=document.getElementById('issueReplyTxt').value.trim();
  if(!txt){ showToast('Write a reply first.','warn'); return; }
  try {
    await updateDoc(doc(db,'issues',id),{adminReply:txt,status:'in_progress',updatedAt:serverTimestamp()});
    await logAdmin('issue_reply',{issueId:id});
    showToast('Reply sent.');
    const i=allIssues.find(x=>x.id===id); if(i){ i.adminReply=txt; i.status='in_progress'; }
    closeModal('issueModal'); loadIssues(true);
  } catch(e){ showToast(e.message,'error'); }
};
window.resolveIssue = async id => {
  if(!guardWrite('resolve issues')) return;
  try {
    await updateDoc(doc(db,'issues',id),{status:'resolved',resolvedAt:serverTimestamp()});
    await logAdmin('issue_update',{issueId:id,newStatus:'resolved'});
    showToast('Issue resolved.'); loadIssues(true); loadDashboard();
  } catch(e){ showToast(e.message,'error'); }
};
window.progressIssue = async id => {
  if(!guardWrite('update issue status')) return;
  try {
    await updateDoc(doc(db,'issues',id),{status:'in_progress',updatedAt:serverTimestamp()});
    await logAdmin('issue_update',{issueId:id,newStatus:'in_progress'});
    showToast('Set to In Progress.','warn'); loadIssues(true);
  } catch(e){ showToast(e.message,'error'); }
};

/* ════════════════════════════════════════════
   AUDIT LOGS
════════════════════════════════════════════ */
async function loadLogs(force=false){
  if(!force&&allLogs.length){ renderLogs(allLogs); return; }
  document.getElementById('logs-list').innerHTML='<div class="empty"><span class="loader"></span></div>';
  try {
    const snap=await getDocs(query(collection(db,'god_audit'),orderBy('ts','desc'),limit(150)));
    RC.add(snap.docs.length);
    allLogs=snap.docs.map(d=>({id:d.id,...d.data()}));
    renderLogs(allLogs);
  } catch(e){
    document.getElementById('logs-list').innerHTML='<div class="empty"><i class="fas fa-terminal"></i><p>No audit logs yet.</p></div>';
  }
}
function renderLogs(logs){
  if(!logs.length){ document.getElementById('logs-list').innerHTML='<div class="empty"><i class="fas fa-terminal"></i><p>No logs yet.</p></div>'; return; }
  const colors={login:'var(--green)',logout:'var(--sub)',ban:'var(--red)',unban:'var(--green)',
    delete_user:'var(--red)',bulk_delete:'var(--red)',bulk_ban:'var(--red)',
    payment_update:'var(--amber)',issue_update:'var(--accent)',issue_reply:'var(--cyan)',
    announcement:'var(--accent2)',extend_sub:'var(--green)'};
  document.getElementById('logs-list').innerHTML=logs.map(l=>`
    <div class="log-item">
      <div class="log-dot" style="background:${colors[l.action]||'var(--sub)'}"></div>
      <div>
        <div class="log-txt">
          <strong>${(l.action||'—').toUpperCase().replace(/_/g,' ')}</strong>
          ${l.details?.targetName?` → ${l.details.targetName}`:''}
          ${l.details?.newStatus?` → ${l.details.newStatus}`:''}
          ${l.details?.email?` (${l.details.email})`:''}
          ${l.details?.count?` (${l.details.count} users)`:''}
        </div>
        <div class="log-meta">${fmtDatetime(l.ts)} · UID: ${(l.uid||'—').slice(0,12)}…</div>
      </div>
    </div>`).join('');
}
window.filterLogs = () => {
  const q =document.getElementById('logSearch').value.toLowerCase();
  const ac=document.getElementById('logActionFilter').value;
  renderLogs(allLogs.filter(l=>{
    const m=!q||JSON.stringify(l).toLowerCase().includes(q);
    return m&&(!ac||l.action===ac);
  }));
};

/* ════════════════════════════════════════════
   ANALYTICS
════════════════════════════════════════════ */
async function loadAnalytics(force=false){
  if(!force&&allUsers.length&&allPayments.length){ renderAnalytics(); return; }
  /* BUG FIX #4: Always fetch when empty, even on direct navigation */
  if(!allUsers.length){
    const s=await getDocs(collection(db,'users'));
    RC.add(s.docs.length); allUsers=s.docs.map(d=>({id:d.id,...d.data()}));
  }
  if(!allPayments.length){
    try{ const s=await getDocs(collection(db,'payments')); RC.add(s.docs.length); allPayments=s.docs.map(d=>({id:d.id,...d.data()})); }catch{}
  }
  if(!allIssues.length){
    try{ const s=await getDocs(collection(db,'issues')); RC.add(s.docs.length); allIssues=s.docs.map(d=>({id:d.id,...d.data()})); }catch{}
  }
  renderAnalytics();
}
function renderAnalytics(){
  const now=new Date();
  const days14=Array.from({length:14},(_,i)=>{ const d=new Date(now); d.setDate(d.getDate()-13+i); return d; });
  const regByDay=days14.map(d=>{
    const ds=d.toISOString().slice(0,10);
    return allUsers.filter(u=>{ if(!u.createdAt) return false; try{ const ud=(u.createdAt.toDate?u.createdAt.toDate():new Date(u.createdAt)).toISOString().slice(0,10); return ud===ds; }catch{ return false; } }).length;
  });
  renderBarChart('chart-regs',regByDay,days14.map(d=>d.toLocaleDateString('en-GB',{day:'2-digit',month:'short'})),'var(--grad)');

  const mos6=Array.from({length:6},(_,i)=>{ const d=new Date(now); d.setMonth(d.getMonth()-5+i); return d; });
  const revByMo=mos6.map(d=>{
    const mo=d.toISOString().slice(0,7);
    return allPayments.filter(p=>{ if(!p.createdAt||p.status!=='paid') return false; try{ const pd=(p.createdAt.toDate?p.createdAt.toDate():new Date(p.createdAt)).toISOString().slice(0,7); return pd===mo; }catch{ return false; } }).reduce((s,p)=>s+(+p.amount||0),0);
  });
  renderBarChart('chart-rev',revByMo,mos6.map(d=>d.toLocaleDateString('en-GB',{month:'short',year:'2-digit'})),'var(--grad2)');

  const types={};
  allUsers.forEach(u=>{ const tp=u.projectType||'other'; types[tp]=(types[tp]||0)+1; });
  const tColors={gym:'var(--accent)',restaurant:'var(--amber)',teacher_crm:'var(--accent2)',
    clinic:'#f472b6',retail:'var(--cyan)',real:'var(--green)',general_sales:'#10b981',ngo:'var(--red)',other:'var(--sub)'};
  document.getElementById('analytics-types').innerHTML=Object.entries(types).sort((a,b)=>b[1]-a[1]).map(([tp,c])=>`
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:.6rem;">
      <span class="pt-${tp}" style="font-size:.8rem;font-weight:700;">${ptLabel(tp)}</span>
      <div style="display:flex;align-items:center;gap:.5rem;">
        <div style="width:80px;height:5px;background:var(--border);border-radius:3px;overflow:hidden;">
          <div style="width:${Math.round(c/allUsers.length*100)}%;height:100%;background:${tColors[tp]||'var(--accent)'};border-radius:3px;"></div>
        </div>
        <span class="mono" style="font-size:.72rem;">${c}</span>
      </div>
    </div>`).join('')||'<p class="dim" style="font-size:.8rem;">No data</p>';

  const act=allUsers.filter(isActive).length;
  const ina=allUsers.length-act;
  document.getElementById('analytics-activity').innerHTML=[['Active',act,'var(--green)'],['Inactive/Banned',ina,'var(--red)']].map(([l,c,col])=>`
    <div style="margin-bottom:.85rem;">
      <div style="display:flex;justify-content:space-between;font-size:.78rem;margin-bottom:.3rem;">
        <span style="color:${col};font-weight:700;">${l}</span>
        <span class="mono">${c} (${Math.round(c/Math.max(allUsers.length,1)*100)}%)</span>
      </div>
      <div style="height:7px;background:var(--border);border-radius:4px;overflow:hidden;">
        <div style="width:${Math.round(c/Math.max(allUsers.length,1)*100)}%;height:100%;background:${col};border-radius:4px;"></div>
      </div>
    </div>`).join('');

  const openIs=allIssues.filter(i=>i.status==='open').length;
  const progIs=allIssues.filter(i=>i.status==='in_progress').length;
  const doneIs=allIssues.filter(i=>i.status==='resolved').length;
  document.getElementById('analytics-issues').innerHTML=[['Open',openIs,'var(--red)'],['In Progress',progIs,'var(--amber)'],['Resolved',doneIs,'var(--green)']].map(([l,c,col])=>`
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:.75rem;">
      <span style="font-size:.8rem;font-weight:700;color:${col};">${l}</span>
      <span class="mono badge bg-gray">${c}</span>
    </div>`).join('');

  const plans={};
  allUsers.forEach(u=>{ const p=u.plan||'free'; plans[p]=(plans[p]||0)+1; });
  const pColors={free:'var(--sub)',basic:'var(--accent)',pro:'#a78bfa',enterprise:'var(--amber)'};
  document.getElementById('analytics-plans').innerHTML=Object.entries(plans).sort((a,b)=>b[1]-a[1]).map(([p,c])=>`
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:.6rem;">
      <span style="font-size:.8rem;font-weight:700;color:${pColors[p]||'var(--sub)'};">${p}</span>
      <div style="display:flex;align-items:center;gap:.5rem;">
        <div style="width:80px;height:5px;background:var(--border);border-radius:3px;overflow:hidden;">
          <div style="width:${Math.round(c/allUsers.length*100)}%;height:100%;background:${pColors[p]||'var(--sub)'};border-radius:3px;"></div>
        </div>
        <span class="mono" style="font-size:.72rem;">${c}</span>
      </div>
    </div>`).join('');
}

/* ════════════════════════════════════════════
   CHARTS — SVG with gridlines & value labels
════════════════════════════════════════════ */
function renderBarChart(id,vals,labels,color){
  const max=Math.max(...vals,1);
  const el=document.getElementById(id);
  if(!el) return;
  const W=600,H=130,pL=30,pB=24,pT=14,pR=8;
  const cW=W-pL-pR, cH=H-pB-pT;
  const total=vals.length;
  const gap=cW/total;
  const barW=Math.max(4,gap*0.55);

  const gridLines=[0,0.5,1].map(pct=>{
    const y=pT+cH*(1-pct);
    const lbl=pct===0?'0':pct===0.5?Math.round(max/2).toString():max.toString();
    return `<line x1="${pL}" x2="${W-pR}" y1="${y}" y2="${y}" stroke="rgba(100,130,255,.07)" stroke-width="1"/>
    <text x="${pL-4}" y="${y+4}" text-anchor="end" fill="rgba(107,122,171,.45)" font-size="8" font-family="JetBrains Mono,monospace">${lbl}</text>`;
  }).join('');

  const step=total>10?2:1;
  const bars=vals.map((v,i)=>{
    const x=pL+i*gap+gap/2-barW/2;
    const bH=Math.max(2,(v/max)*cH);
    const y=pT+cH-bH;
    const lbl=labels[i]||'';
    const showLbl=i%step===0||i===total-1;
    return `<rect x="${x}" y="${y}" width="${barW}" height="${bH}" rx="3" fill="${color}" opacity="0.9">
      <title>${lbl}: ${v}</title></rect>
    ${v>0?`<text x="${x+barW/2}" y="${y-3}" text-anchor="middle" fill="rgba(221,227,255,.75)" font-size="8" font-family="JetBrains Mono,monospace">${v}</text>`:''}
    ${showLbl?`<text x="${x+barW/2}" y="${H-5}" text-anchor="middle" fill="rgba(107,122,171,.7)" font-size="7.5" font-family="JetBrains Mono,monospace">${lbl}</text>`:''}`;
  }).join('');

  el.innerHTML=`<svg viewBox="0 0 ${W} ${H}" width="100%" height="100%" xmlns="http://www.w3.org/2000/svg" style="display:block;">
    ${gridLines}
    <line x1="${pL}" x2="${pL}" y1="${pT}" y2="${pT+cH}" stroke="rgba(100,130,255,.1)" stroke-width="1"/>
    <line x1="${pL}" x2="${W-pR}" y1="${pT+cH}" y2="${pT+cH}" stroke="rgba(100,130,255,.1)" stroke-width="1"/>
    ${vals.every(v=>v===0)?`<text x="${W/2}" y="${H/2}" text-anchor="middle" fill="rgba(107,122,171,.5)" font-size="12" font-family="Outfit,sans-serif">No data</text>`:''}
    ${bars}
  </svg>`;
}

/* ════════════════════════════════════════════
   ANNOUNCEMENTS
════════════════════════════════════════════ */
async function loadAnnouncements(){
  document.getElementById('ann-list').innerHTML='<div class="empty"><span class="loader"></span></div>';
  try {
    const snap=await getDocs(query(collection(db,'announcements'),orderBy('createdAt','desc'),limit(20)));
    RC.add(snap.docs.length);
    if(!snap.docs.length){ document.getElementById('ann-list').innerHTML='<div class="empty"><i class="fas fa-bullhorn"></i><p>No announcements yet.</p></div>'; return; }
    const typeIcon={info:'ℹ️',warning:'⚠️',success:'✅',update:'🚀',maintenance:'🔧'};
    document.getElementById('ann-list').innerHTML=`<div style="padding:.5rem .75rem;">`+snap.docs.map(d=>{
      const a=d.data();
      return `<div class="ann-card">
        <div class="ann-card-head">
          <span class="ann-card-title">${typeIcon[a.type]||'ℹ️'} ${a.title||'Untitled'}</span>
          <span class="badge bg-gray">${a.target||'all'}</span>
        </div>
        <div class="ann-card-body">${a.body||''}</div>
        <div class="ann-card-meta">${fmtDatetime(a.createdAt)}</div>
      </div>`;
    }).join('')+'</div>';
  } catch(e){
    document.getElementById('ann-list').innerHTML='<div class="empty"><i class="fas fa-bullhorn"></i><p>Announcements collection not found.</p></div>';
  }
}
window.sendAnnouncement = async () => {
  if(!guardWrite('send announcements')) return;
  const body  =document.getElementById('annBody').value.trim();
  const target=document.getElementById('annTarget').value;
  const type  =document.getElementById('annType').value;
  if(!title||!body){ showToast('Fill in title and message.','warn'); return; }
  try {
    await addDoc(collection(db,'announcements'),{title,body,target,type,createdAt:serverTimestamp(),createdBy:auth.currentUser?.uid});
    await logAdmin('announcement',{title,target,type});
    showToast('Announcement sent!');
    document.getElementById('annTitle').value='';
    document.getElementById('annBody').value='';
    loadAnnouncements();
  } catch(e){ showToast(e.message,'error'); }
};

/* ════════════════════════════════════════════
   GLOBAL SEARCH
════════════════════════════════════════════ */
window.globalSearchFn = q => {
  if(!q||q.length<2) return;
  /* BUG FIX #6: set value BEFORE nav so filterUsers() called by nav has the query */
  document.getElementById('userSearch').value=q;
  const usersItem=document.querySelector('[data-page=users]');
  if(usersItem.classList.contains('active')){
    filterUsers(); /* already on users page, just filter */
  } else {
    /* nav will call loadUsers() which calls renderUsers(allUsers), then we filter */
    nav(usersItem);
    /* wait for potential async load, then re-apply filter */
    setTimeout(()=>{ document.getElementById('userSearch').value=q; filterUsers(); },400);
  }
};

/* ════════════════════════════════════════════
   UTILITY
════════════════════════════════════════════ */
/* BUG FIX #6: esc() now handles &, <, > to prevent broken onclick attributes */
const esc = s => (s||'')
  .replace(/&/g,'&amp;')
  .replace(/"/g,'&quot;')
  .replace(/'/g,'&#39;')
  .replace(/</g,'&lt;')
  .replace(/>/g,'&gt;');

/* ════════════════════════════════════════════
   FIREBASE PAGE — Real-time audit + limits
════════════════════════════════════════════ */
let allFbLogs = [];

async function loadFirebasePage(force=false){
  /* Only superadmin can access this page */
  if(!isSuperAdmin()){
    document.getElementById('fb-log-list').innerHTML=`
      <div class="empty" style="padding:2rem;text-align:center;">
        <i class="fas fa-lock" style="font-size:2rem;color:var(--sub);opacity:.4;"></i>
        <p style="color:var(--sub);font-size:.85rem;margin-top:.75rem;">هذه الصفحة للسوبر أدمن فقط</p>
      </div>`;
    return;
  }
  /* Update reads bar */
  const n   = RC.get();
  const pct = Math.min(n/50000*100,100);
  const el  = document.getElementById('fbs-reads');
  const fill= document.getElementById('fbs-reads-fill');
  const fbl = document.getElementById('fbl-reads');
  const fbln= document.getElementById('fbl-reads-n');
  if(el)   el.textContent  = n.toLocaleString();
  if(fill) fill.style.width= pct+'%';
  if(fbl)  fbl.style.width = pct+'%';
  if(fbln) fbln.textContent= n.toLocaleString();

  /* Auth users count from allUsers cache */
  const uCount = allUsers.length || 0;
  const uEl    = document.getElementById('fbs-users');
  const uFill  = document.getElementById('fbs-users-fill');
  const uFbl   = document.getElementById('fbl-auth');
  const uFbln  = document.getElementById('fbl-auth-n');
  if(uEl)   uEl.textContent  = uCount.toLocaleString();
  if(uFill) uFill.style.width= Math.min(uCount/10000*100,100)+'%';
  if(uFbl)  uFbl.style.width = Math.min(uCount/10000*100,100)+'%';
  if(uFbln) uFbln.textContent= uCount.toLocaleString();

  /* Load audit logs */
  if(!force && allFbLogs.length){ renderFbLogs(allFbLogs); return; }
  document.getElementById('fb-log-list').innerHTML='<div class="empty"><span class="loader"></span></div>';
  try{
    const snap = await getDocs(query(collection(db,'god_audit'), orderBy('ts','desc'), limit(300)));
    RC.add(snap.docs.length);
    allFbLogs = snap.docs.map(d=>({id:d.id,...d.data()}));
    /* Update log count */
    const lEl = document.getElementById('fbs-logs');
    const lFbl= document.getElementById('fbs-logs-fill');
    if(lEl) lEl.textContent = allFbLogs.length.toLocaleString();
    renderFbLogs(allFbLogs);
  } catch(e){
    document.getElementById('fb-log-list').innerHTML='<div class="empty"><i class="fas fa-fire" style="color:#ff6d00;"></i><p style="color:var(--sub);font-size:.8rem;">تعذّر تحميل السجلات: '+e.message+'</p></div>';
  }
}

const FB_ACTION_AR = {
  login:          { ar:'تسجيل دخول',       icon:'fa-right-to-bracket', color:'var(--green)' },
  logout:         { ar:'تسجيل خروج',        icon:'fa-right-from-bracket', color:'var(--sub)' },
  ban:            { ar:'حظر مستخدم',        icon:'fa-ban',             color:'var(--red)' },
  unban:          { ar:'رفع الحظر',         icon:'fa-check-circle',    color:'var(--green)' },
  delete_user:    { ar:'حذف مستخدم',        icon:'fa-trash',           color:'var(--red)' },
  bulk_ban:       { ar:'حظر جماعي',         icon:'fa-ban',             color:'var(--red)' },
  bulk_delete:    { ar:'حذف جماعي',         icon:'fa-trash',           color:'var(--red)' },
  extend_sub:     { ar:'تمديد اشتراك',      icon:'fa-calendar-plus',   color:'var(--amber)' },
  payment_update: { ar:'تحديث دفعة',        icon:'fa-credit-card',     color:'var(--amber)' },
  issue_update:   { ar:'تحديث مشكلة',       icon:'fa-triangle-exclamation', color:'var(--accent)' },
  issue_reply:    { ar:'رد على مشكلة',      icon:'fa-reply',           color:'var(--cyan)' },
  announcement:   { ar:'إعلان',             icon:'fa-bullhorn',        color:'var(--accent2)' },
  restore_all_banned:{ ar:'استعادة محظورين',icon:'fa-rotate-left',     color:'var(--green)' },
};

function renderFbLogs(logs){
  const list = document.getElementById('fb-log-list');
  if(!list) return;
  if(!logs.length){
    list.innerHTML='<div class="empty"><i class="fas fa-fire" style="color:#ff6d00;opacity:.3;font-size:2rem;"></i><p style="color:var(--sub);font-size:.8rem;margin-top:.75rem;">لا توجد عمليات مسجّلة بعد</p></div>';
    return;
  }
  list.innerHTML = logs.map(l=>{
    const meta = FB_ACTION_AR[l.action] || { ar: l.action||'—', icon:'fa-circle', color:'var(--sub)' };
    const ts   = fmtDatetime(l.ts);
    const uid  = l.uid ? l.uid.slice(0,16)+'…' : '—';
    /* Build details string */
    const parts=[];
    if(l.details?.targetName)    parts.push('<span style="color:var(--text);font-weight:600;">→ '+esc(l.details.targetName)+'</span>');
    if(l.details?.email)         parts.push('<span style="color:var(--sub);">'+esc(l.details.email)+'</span>');
    if(l.details?.newStatus)     parts.push('<span style="color:var(--amber);">→ '+esc(l.details.newStatus)+'</span>');
    if(l.details?.plan)          parts.push('<span style="color:var(--accent);">خطة: '+esc(l.details.plan)+'</span>');
    if(l.details?.count)         parts.push('<span style="color:var(--amber);">('+l.details.count+' مستخدمين)</span>');
    if(l.details?.title)         parts.push('"'+esc(l.details.title)+'"');
    if(l.details?.target)        parts.push('→ '+esc(l.details.target));
    if(l.details?.note)          parts.push('<span style="color:var(--sub);font-style:italic;">'+esc(l.details.note)+'</span>');
    return `<div class="fb-log-item">
      <div class="fb-log-dot" style="background:${meta.color};box-shadow:0 0 6px ${meta.color}66;"></div>
      <div class="fb-log-icon" style="color:${meta.color};"><i class="fas ${meta.icon}"></i></div>
      <div class="fb-log-body">
        <div class="fb-log-action" style="color:${meta.color};">${meta.ar}</div>
        <div class="fb-log-details">${parts.join(' · ')}</div>
        <div class="fb-log-meta">
          <i class="fas fa-clock" style="opacity:.5;font-size:.6rem;"></i> ${ts}
          &nbsp;·&nbsp;
          <i class="fas fa-fingerprint" style="opacity:.5;font-size:.6rem;"></i>
          <span class="mono" style="font-size:.62rem;color:var(--muted);">${uid}</span>
        </div>
      </div>
    </div>`;
  }).join('');
}

window.filterFbLogs = () => {
  const q      = (document.getElementById('fbLogSearch')?.value||'').toLowerCase();
  const action = document.getElementById('fbLogAction')?.value||'';
  const filtered = allFbLogs.filter(l=>{
    const matchAction = !action || l.action===action;
    const str = JSON.stringify(l).toLowerCase();
    const matchQ = !q || str.includes(q);
    return matchAction && matchQ;
  });
  renderFbLogs(filtered);
};


/* ── Error Boundary ── */
window.addEventListener('unhandledrejection', e => {
  const err=e.reason; if(!err) return;
  if(err.code==='permission-denied'){ showToast('⛔ Permission denied. You may have been logged out.','error'); return; }
  if(err.code==='unavailable'){ showToast('📡 Firebase offline. Check your connection.','warn'); return; }
  if(err.code==='quota-exceeded'){ showToast('📊 Firestore quota exceeded for today.','error'); return; }
  if(err instanceof TypeError && err.message?.includes('fetch')){ showToast('🌐 Network error. Check your connection.','warn'); return; }
  console.error('[Unhandled]', err);
});

/* ── PDF Export ── */
window.exportUsersPDF = () => {
  if(!allUsers.length){ showToast('Load users first.','warn'); return; }
  const win=window.open('','_blank');
  const now=new Date().toLocaleDateString('en-GB',{day:'2-digit',month:'long',year:'numeric'});
  win.document.write(`<!DOCTYPE html><html dir="ltr"><head><meta charset="UTF-8"><title>GOD PANEL — Users Export</title><style>*{box-sizing:border-box;margin:0;padding:0;}body{font-family:'Segoe UI',sans-serif;font-size:11px;color:#111;padding:20px;}h1{font-size:18px;margin-bottom:4px;}.meta{color:#666;font-size:10px;margin-bottom:16px;}table{width:100%;border-collapse:collapse;}th{background:#f3f4f6;text-align:left;padding:6px 8px;font-size:10px;border:1px solid #e5e7eb;}td{padding:5px 8px;border:1px solid #e5e7eb;font-size:10px;}tr:nth-child(even) td{background:#fafafa;}.badge{display:inline-block;padding:1px 6px;border-radius:99px;font-size:9px;font-weight:700;}.active{background:#d1fae5;color:#065f46;}.banned{background:#fee2e2;color:#991b1b;}.deleted{background:#f3f4f6;color:#6b7280;}@media print{body{padding:0;}}</style></head><body><h1>GOD PANEL — All Users</h1><div class="meta">Exported: ${now} · Total: ${allUsers.length} users</div><table><thead><tr><th>#</th><th>Name</th><th>Email</th><th>Type</th><th>Plan</th><th>Phone</th><th>Status</th><th>Registered</th></tr></thead><tbody>${allUsers.map((u,i)=>`<tr><td>${i+1}</td><td>${esc(u.displayName)||'—'}</td><td>${esc(u.email)||'—'}</td><td>${ptLabel(u.projectType)}</td><td>${u.plan||'Free'}</td><td>${u.phone||'—'}</td><td><span class="badge ${u.banned?'banned':u.deleted?'deleted':'active'}">${u.banned?'banned':u.deleted?'deleted':'active'}</span></td><td>${fmtDate(u.createdAt)}</td></tr>`).join('')}</tbody></table><script>window.print();window.onafterprint=()=>window.close();<\/script></body></html>`);
  win.document.close();
};

/* ── Ctrl+F → Focus Search ── */
document.addEventListener('keydown', e => {
  if((e.ctrlKey||e.metaKey) && e.key==='f'){
    const active=document.querySelector('.page.active')||document.querySelector('.page[style*="block"]');
    if(!active) return;
    const s=active.querySelector('input[type="search"],input[id*="Search"],input[id*="search"]');
    if(s){ e.preventDefault(); s.focus(); s.select(); }
  }
});

/* ══════════════════════════════════════════════════════
   SUB-ADMIN MANAGEMENT
══════════════════════════════════════════════════════ */
let allAdmins = [];

async function loadAdmins(force=false){
  if(!isSuperAdmin()){ showToast('Superadmin only.','error'); return; }
  const tbody = document.getElementById('admins-tbody');
  if(!tbody) return;
  tbody.innerHTML = skeletonRows(5,4);
  try {
    const snap = await getDocs(collection(db,'god_admins'));
    allAdmins = snap.docs.map(d=>({id:d.id,...d.data()}));
    renderAdmins(allAdmins);
  } catch(e){ showToast(e.message,'error'); }
}

function renderAdmins(list){
  const tbody = document.getElementById('admins-tbody');
  if(!tbody) return;
  tbody.innerHTML = list.map(a=>`
    <tr>
      <td><div style="display:flex;align-items:center;gap:.6rem;">
        <div class="av" style="width:30px;height:30px;background:${avatarColor(a.email||'')}">${initials(a.displayName||a.email||'?')}</div>
        <div>
          <div style="font-weight:700;font-size:.8rem;">${esc(a.displayName||'—')}</div>
          <div class="mono dim" style="font-size:.68rem;">${esc(a.email||'')}</div>
        </div>
      </div></td>
      <td><span class="badge ${a.role==='admin'?'badge-accent':'badge-sub'}" style="font-size:.72rem;">${a.role||'viewer'}</span></td>
      <td><span style="font-size:.75rem;color:${a.totpEnabled?'var(--green)':'var(--sub)'}">
        <i class="fas fa-${a.totpEnabled?'shield-halved':'shield'}"></i> ${a.totpEnabled?'Enabled':'Disabled'}
      </span></td>
      <td><span class="badge ${a.active!==false?'badge-green':'badge-red'}" style="font-size:.72rem;">${a.active!==false?'Active':'Disabled'}</span></td>
      <td class="mono dim" style="font-size:.72rem;">${fmtDate(a.createdAt)}</td>
      <td><div style="display:flex;gap:.25rem;">
        <button class="btn ghost sm" onclick='editAdmin("${a.id}")'><i class="fas fa-pen"></i></button>
        <button class="btn danger sm" onclick='toggleAdminActive("${a.id}","${esc(a.displayName||a.email||'')}")' title="${a.active!==false?'Disable':'Enable'}">
          <i class="fas fa-${a.active!==false?'ban':'rotate-left'}"></i>
        </button>
        <button class="btn danger sm" onclick='removeAdmin("${a.id}","${esc(a.displayName||a.email||'')}")'><i class="fas fa-trash"></i></button>
      </div></td>
    </tr>`).join('') ||
  `<tr><td colspan="6"><div class="empty-state"><div class="empty-icon"><i class="fas fa-users-gear"></i></div><p>No sub-admins yet</p><small>Click "Add Admin" to create one</small></div></td></tr>`;
}

/* ════════════════════════════════════════════
   ADMIN MODAL — Smart User Search
════════════════════════════════════════════ */
const ROLE_HINTS = {
  viewer: '👁️ <b>Viewer:</b> يشوف كل حاجة بس مش يعدل. يقدر يفتح الـ dashboard، يشوف المستخدمين والمدفوعات والمشاكل، بدون أي صلاحية كتابة.',
  admin:  '🛡️ <b>Admin:</b> يقدر يحظر ويرفع حظر، يعدل حالة المدفوعات، يرد على المشاكل ويحلها، ويعدل الاشتراكات. مش يقدر يضيف أدمن تاني ولا يدخل إعدادات السوبر أدمن.'
};

function _updateRoleHint(){
  const role = document.getElementById('adminFormRole')?.value || 'viewer';
  const el   = document.getElementById('roleHint');
  if(el) el.innerHTML = ROLE_HINTS[role] || '';
}

window.adminUserSearchFn = (q) => {
  const dd = document.getElementById('adminUserDropdown');
  if(!q || q.length < 2){ dd.style.display='none'; return; }
  const lq = q.toLowerCase();
  const hits = allUsers.filter(u =>
    (u.email||'').toLowerCase().includes(lq) ||
    (u.displayName||'').toLowerCase().includes(lq)
  ).slice(0,8);
  if(!hits.length){ dd.style.display='none'; return; }
  dd.innerHTML = hits.map(u=>`
    <div onclick='_pickAdminUser("${u.id}","${esc(u.email||'')}","${esc(u.displayName||u.email||'')}")'
      style="padding:.55rem .85rem;cursor:pointer;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:.6rem;transition:background .15s;"
      onmouseover="this.style.background='var(--bg)'" onmouseout="this.style.background=''">
      <div style="width:30px;height:30px;border-radius:50%;background:var(--accent);display:flex;align-items:center;justify-content:center;font-size:.75rem;font-weight:700;color:#fff;flex-shrink:0;">
        ${(u.displayName||u.email||'?')[0].toUpperCase()}
      </div>
      <div style="min-width:0;">
        <div style="font-size:.82rem;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(u.displayName||'—')}</div>
        <div style="font-size:.74rem;color:var(--sub);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(u.email||'')}</div>
      </div>
    </div>
  `).join('');
  dd.style.display='block';
};

window._pickAdminUser = (uid, email, name) => {
  document.getElementById('adminFormUid').value   = uid;
  document.getElementById('adminFormEmail').value = email;
  document.getElementById('adminFormName').value  = name;
  document.getElementById('adminUserSearch').value= email;
  document.getElementById('adminUserDropdown').style.display='none';
  const sel = document.getElementById('adminSelectedUser');
  document.getElementById('adminSelectedLabel').textContent = `${name}  •  ${email}`;
  sel.style.display='flex';
};

window.clearAdminUserSelection = () => {
  document.getElementById('adminFormUid').value   = '';
  document.getElementById('adminFormEmail').value = '';
  document.getElementById('adminFormName').value  = '';
  document.getElementById('adminUserSearch').value= '';
  document.getElementById('adminSelectedUser').style.display='none';
};

/* Close dropdown on outside click */
document.addEventListener('click', e => {
  if(!e.target.closest('#adminModal')) return;
  if(!e.target.closest('#adminUserSearch') && !e.target.closest('#adminUserDropdown'))
    document.getElementById('adminUserDropdown').style.display='none';
});

window.openAddAdmin = () => {
  if(!isSuperAdmin()){ showToast('Superadmin only.','error'); return; }
  document.getElementById('adminModalTitle').innerHTML = '<i class="fas fa-user-plus"></i> إضافة Sub-Admin';
  document.getElementById('adminFormUid').value   = '';
  document.getElementById('adminFormEmail').value = '';
  document.getElementById('adminFormName').value  = '';
  document.getElementById('adminFormRole').value  = 'viewer';
  document.getElementById('adminFormActive').checked = true;
  document.getElementById('adminFormErr').style.display = 'none';
  document.getElementById('adminUserSearch').value= '';
  document.getElementById('adminUserDropdown').style.display='none';
  document.getElementById('adminSelectedUser').style.display='none';
  _updateRoleHint();
  /* update hint on role change */
  document.getElementById('adminFormRole').onchange = _updateRoleHint;
  openModal('adminModal');
};

window.editAdmin = id => {
  if(!isSuperAdmin()){ showToast('Superadmin only.','error'); return; }
  const a = allAdmins.find(x=>x.id===id);
  if(!a) return;
  document.getElementById('adminModalTitle').innerHTML = '<i class="fas fa-user-gear"></i> تعديل Sub-Admin';
  document.getElementById('adminFormUid').value   = a.id;
  document.getElementById('adminFormEmail').value = a.email||'';
  document.getElementById('adminFormName').value  = a.displayName||'';
  document.getElementById('adminFormRole').value  = a.role||'viewer';
  document.getElementById('adminFormActive').checked = a.active!==false;
  document.getElementById('adminFormErr').style.display = 'none';
  /* pre-fill search label to show current user */
  document.getElementById('adminUserSearch').value = a.email||'';
  document.getElementById('adminUserDropdown').style.display='none';
  const sel = document.getElementById('adminSelectedUser');
  document.getElementById('adminSelectedLabel').textContent = `${a.displayName||a.email}  •  ${a.email||''}`;
  sel.style.display='flex';
  _updateRoleHint();
  document.getElementById('adminFormRole').onchange = _updateRoleHint;
  openModal('adminModal');
};

window.saveAdmin = async () => {
  if(!isSuperAdmin()){ showToast('Superadmin only.','error'); return; }
  const uid   = document.getElementById('adminFormUid').value.trim();
  const email = document.getElementById('adminFormEmail').value.trim();
  const name  = document.getElementById('adminFormName').value.trim();
  const role  = document.getElementById('adminFormRole').value;
  const active= document.getElementById('adminFormActive').checked;
  const errEl = document.getElementById('adminFormErr');
  errEl.style.display='none';
  if(!uid||!email){ errEl.textContent='UID and Email are required.'; errEl.style.display='block'; return; }
  try {
    await setDoc(doc(db,'god_admins',uid),{
      uid, email, displayName:name||email.split('@')[0],
      role, active,
      updatedAt:serverTimestamp(),
      ...(allAdmins.find(a=>a.id===uid)?{}:{createdAt:serverTimestamp(), createdBy:auth.currentUser?.uid})
    },{merge:true});
    await logAdmin('admin_saved',{targetUid:uid,email,role});
    showToast(uid?'Admin updated.':'Admin added.');
    closeModal('adminModal');
    loadAdmins(true);
  } catch(e){ errEl.textContent=e.message; errEl.style.display='block'; }
};

window.toggleAdminActive = (id,name) => {
  if(!isSuperAdmin()){ showToast('Superadmin only.','error'); return; }
  const a = allAdmins.find(x=>x.id===id);
  if(!a) return;
  const next = a.active===false;
  showConfirm(`${next?'Enable':'Disable'} "${name}"?`,`This admin will ${next?'regain':'lose'} access immediately.`,async()=>{
    await updateDoc(doc(db,'god_admins',id),{active:next,updatedAt:serverTimestamp()});
    await logAdmin('admin_toggle',{targetUid:id,active:next});
    showToast(`Admin ${next?'enabled':'disabled'}.`,next?'success':'warn');
    loadAdmins(true);
  },next?'warn':'danger');
};

window.removeAdmin = (id,name) => {
  if(!isSuperAdmin()){ showToast('Superadmin only.','error'); return; }
  showConfirm(`Remove "${name}"?`,'This admin will lose all access. Cannot be undone.',async()=>{
    await deleteDoc(doc(db,'god_admins',id));
    await logAdmin('admin_removed',{targetUid:id,name});
    showToast(`${name} removed.`,'warn');
    loadAdmins(true);
  },'danger');
};

/* ══════════════════════════════════════════════════════
   TOTP SETUP — Settings Page
══════════════════════════════════════════════════════ */
window.open2FASetup = async () => {
  const user = auth.currentUser;
  if(!user) return;
  const secret = await TOTP.generateSecret();
  const url    = TOTP.getOtpUrl(secret, user.email||'admin');
  document.getElementById('totpSecret').textContent = secret;
  document.getElementById('totpSetupErr').style.display='none';
  document.getElementById('totpSetupToken').value = '';
  window._setupSecret = secret;
  try {
    const QR = await import('https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js').catch(()=>null);
    const qrEl = document.getElementById('totpQR');
    qrEl.innerHTML='';
    if(window.QRCode){
      new window.QRCode(qrEl,{text:url,width:180,height:180,colorDark:'#6C63FF',colorLight:'#ffffff'});
    } else {
      qrEl.innerHTML=`<a href="${url}" style="font-size:.72rem;color:var(--accent);word-break:break-all;">${url}</a>`;
    }
  } catch(e){}
  openModal('totpSetupModal');
};

window.confirmTOTPSetup = async () => {
  const token = document.getElementById('totpSetupToken').value.trim();
  const errEl = document.getElementById('totpSetupErr');
  errEl.style.display='none';
  if(!token||token.length!==6){ errEl.textContent='Enter 6-digit code from your app.'; errEl.style.display='block'; return; }
  const ok = await TOTP.verify(window._setupSecret, token);
  if(!ok){ errEl.textContent='❌ Wrong code. Make sure your app time is correct.'; errEl.style.display='block'; return; }
  try {
    const user = auth.currentUser;
    if(user.uid === SUPER_ADMIN_UID){
      await setDoc(doc(db,'god_2fa',user.uid),{enabled:true,secret:window._setupSecret,enabledAt:serverTimestamp()});
    } else {
      await updateDoc(doc(db,'god_admins',user.uid),{totpEnabled:true,totpSecret:window._setupSecret});
    }
    await logAdmin('2fa_enabled',{});
    showToast('✅ 2FA enabled successfully.','success');
    closeModal('totpSetupModal');
    window._setupSecret=null;
    render2FAStatus(true);
  } catch(e){ errEl.textContent=e.message; errEl.style.display='block'; }
};

window.disable2FA = async () => {
  showConfirm('Disable 2FA?','Your account will be less secure without 2FA.',async()=>{
    try {
      const user=auth.currentUser;
      if(user.uid===SUPER_ADMIN_UID){
        await setDoc(doc(db,'god_2fa',user.uid),{enabled:false,secret:null,disabledAt:serverTimestamp()});
      } else {
        await updateDoc(doc(db,'god_admins',user.uid),{totpEnabled:false,totpSecret:null});
      }
      await logAdmin('2fa_disabled',{});
      showToast('2FA disabled.','warn');
      render2FAStatus(false);
    } catch(e){ showToast(e.message,'error'); }
  },'danger');
};

async function render2FAStatus(enabled){
  const box = document.getElementById('twoFAStatusBox');
  if(!box) return;
  box.innerHTML = enabled
    ? `<div style="display:flex;align-items:center;gap:.75rem;padding:.85rem;background:rgba(46,213,115,.08);border:1px solid rgba(46,213,115,.25);border-radius:10px;">
         <i class="fas fa-shield-halved" style="color:var(--green);font-size:1.2rem;"></i>
         <div><div style="font-weight:700;font-size:.85rem;color:var(--green);">2FA is Active</div>
         <div style="font-size:.75rem;color:var(--sub);">Your account is protected with TOTP authentication.</div></div>
         <button class="btn danger sm" style="margin-left:auto;" onclick="disable2FA()"><i class="fas fa-ban"></i> Disable</button>
       </div>`
    : `<div style="display:flex;align-items:center;gap:.75rem;padding:.85rem;background:rgba(255,71,87,.08);border:1px solid rgba(255,71,87,.25);border-radius:10px;">
         <i class="fas fa-shield" style="color:var(--red);font-size:1.2rem;"></i>
         <div><div style="font-weight:700;font-size:.85rem;color:var(--red);">2FA is Disabled</div>
         <div style="font-size:.75rem;color:var(--sub);">Enable 2FA to protect your account.</div></div>
         <button class="btn accent sm" style="margin-left:auto;" onclick="open2FASetup()"><i class="fas fa-shield-halved"></i> Enable 2FA</button>
       </div>`;
}

async function load2FAStatus(){
  const user=auth.currentUser;
  if(!user) return;
  try {
    if(user.uid===SUPER_ADMIN_UID){
      const snap=await getDoc(doc(db,'god_2fa',user.uid));
      render2FAStatus(snap.exists()&&snap.data().enabled===true);
    } else {
      const snap=await getDoc(doc(db,'god_admins',user.uid));
      render2FAStatus(snap.exists()&&snap.data().totpEnabled===true);
    }
  } catch(e){ render2FAStatus(false); }
}

/* ══════════════════════════════════════════════════════
   TICKET ASSIGNMENT SYSTEM
   يضيف حقول: assignedTo (uid), assignedName, assignedAt
   على issues collection
══════════════════════════════════════════════════════ */
window.openAssignModal = async (issueId) => {
  if(!isAdminRole()){ showToast('Admins only.','error'); return; }
  try {
    const snap = await getDocs(collection(db,'god_admins'));
    const admins = snap.docs.map(d=>({id:d.id,...d.data()})).filter(a=>a.active!==false);
    const issue  = allIssues.find(x=>x.id===issueId)||{};
    const body   = document.getElementById('assignModalBody');
    if(!body) return;
    body.innerHTML=`
      <p style="font-size:.82rem;color:var(--sub);margin-bottom:1rem;">
        Issue: <strong style="color:var(--text);">${esc(issue.title||issue.description||issueId)}</strong>
      </p>
      <label class="lbl">Assign to</label>
      <select class="inp" id="assignSelect" style="margin-bottom:1rem;">
        <option value="">— Unassigned —</option>
        ${admins.map(a=>`<option value="${a.id}" data-name="${esc(a.displayName||a.email)}" ${issue.assignedTo===a.id?'selected':''}>
          ${esc(a.displayName||a.email)} (${a.role})
        </option>`).join('')}
        <option value="${SUPER_ADMIN_UID}" ${issue.assignedTo===SUPER_ADMIN_UID?'selected':''}>Super Admin (me)</option>
      </select>
      <p class="hint-text">The assigned admin will see this issue highlighted in their dashboard.</p>`;
    document.getElementById('assignModalFoot').innerHTML=`
      <button class="btn accent sm" onclick='confirmAssign("${issueId}")'><i class="fas fa-check"></i> Assign</button>
      <button class="btn ghost sm" onclick="closeModal('assignModal')" style="margin-left:auto;">Cancel</button>`;
    openModal('assignModal');
  } catch(e){ showToast(e.message,'error'); }
};

window.confirmAssign = async (issueId) => {
  const sel     = document.getElementById('assignSelect');
  const uid     = sel.value;
  const name    = sel.selectedOptions[0]?.dataset.name || (uid===SUPER_ADMIN_UID?'Super Admin':'');
  try {
    const upd = uid
      ? {assignedTo:uid, assignedName:name, assignedAt:serverTimestamp(), status:'in_progress', updatedAt:serverTimestamp()}
      : {assignedTo:null, assignedName:null, assignedAt:null, updatedAt:serverTimestamp()};
    await updateDoc(doc(db,'issues',issueId), upd);
    await logAdmin('issue_assigned',{issueId, assignedTo:uid, assignedName:name});
    showToast(uid?`Assigned to ${name}.`:'Unassigned.','success');
    closeModal('assignModal');
    loadIssues(true);
  } catch(e){ showToast(e.message,'error'); }
};

function assignBadge(issue){
  if(!issue.assignedTo) return '<span style="font-size:.7rem;color:var(--sub);">—</span>';
  const isMine = issue.assignedTo === auth.currentUser?.uid;
  return `<span style="font-size:.72rem;padding:.15rem .5rem;border-radius:99px;background:${isMine?'rgba(108,99,255,.15)':'rgba(0,212,170,.1)'};color:${isMine?'var(--accent)':'var(--green)'};font-weight:600;">
    <i class="fas fa-user-check" style="font-size:.65rem;"></i> ${esc(issue.assignedName||'Admin')}
  </span>`;
}
