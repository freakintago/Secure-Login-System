require("dotenv").config();
const path=require("path"),fs=require("fs"),crypto=require("crypto");
const express=require("express"),session=require("express-session");
const SQLiteStore=require("connect-sqlite3")(session);
const sqlite3=require("sqlite3").verbose(),bcrypt=require("bcryptjs");
const helmet=require("helmet");
const {rateLimit}=require("express-rate-limit");
const app=express(),PORT=process.env.PORT||3000;
const DATA_DIR=path.resolve(process.env.DATA_DIR||path.join(__dirname,"data"));
fs.mkdirSync(DATA_DIR,{recursive:true});
const db=new sqlite3.Database(path.join(DATA_DIR,"users.sqlite"));
db.serialize(()=>db.run(`CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL COLLATE NOCASE UNIQUE,
 password_hash TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`));
app.disable("x-powered-by");
if(process.env.NODE_ENV==="production")app.set("trust proxy",1);
app.use(helmet({contentSecurityPolicy:{directives:{
 defaultSrc:["'self'"],styleSrc:["'self'"],scriptSrc:["'self'"],
 imgSrc:["'self'","data:"],connectSrc:["'self'"],objectSrc:["'none'"],
 upgradeInsecureRequests:[]
}}}));
app.use(express.json({limit:"10kb"}));
app.use(express.static(path.join(__dirname,"public")));
app.use(session({
 store:new SQLiteStore({db:"sessions.sqlite",dir:DATA_DIR,concurrentDB:true}),
 name:"secure_login.sid",
 secret:process.env.SESSION_SECRET||crypto.randomBytes(48).toString("hex"),
 resave:false,saveUninitialized:false,
 cookie:{httpOnly:true,secure:process.env.NODE_ENV==="production",sameSite:"lax",maxAge:7200000}
}));
const authLimiter=rateLimit({windowMs:900000,limit:10,standardHeaders:"draft-7",legacyHeaders:false,
 message:{error:"Too many attempts. Please wait 15 minutes and try again."}});
function validCredentials(u,p){return typeof u==="string"&&/^[a-zA-Z0-9_]{3,24}$/.test(u)&&typeof p==="string"&&p.length>=10&&p.length<=72;}
function run(sql,params=[]){return new Promise((resolve,reject)=>db.run(sql,params,function(e){if(e)reject(e);else resolve({lastID:this.lastID});}));}
function get(sql,params=[]){return new Promise((resolve,reject)=>db.get(sql,params,(e,row)=>e?reject(e):resolve(row)));}
app.get("/healthz",(_req,res)=>res.json({status:"ok"}));
app.post("/api/register",authLimiter,async(req,res)=>{
 const {username,password}=req.body||{};
 if(!validCredentials(username,password))return res.status(400).json({error:"Use a 3–24 character username (letters, numbers, underscore) and a password of 10–72 characters."});
 try{
  const hash=await bcrypt.hash(password,12);
  await run("INSERT INTO users(username,password_hash) VALUES(?,?)",[username,hash]);
  req.session.regenerate(e=>{if(e)return res.status(500).json({error:"Could not create a session."});req.session.user={username};res.status(201).json({message:"Account created.",username});});
 }catch(e){if(e.code==="SQLITE_CONSTRAINT")return res.status(409).json({error:"That username is already taken."});res.status(500).json({error:"Registration failed. Please try again."});}
});
app.post("/api/login",authLimiter,async(req,res)=>{
 const {username,password}=req.body||{};
 if(typeof username!=="string"||typeof password!=="string"||username.length>24||password.length>72)return res.status(400).json({error:"Enter a valid username and password."});
 try{
  const user=await get("SELECT username,password_hash FROM users WHERE username=?",[username]);
  const ok=user?await bcrypt.compare(password,user.password_hash):false;
  if(!ok)return res.status(401).json({error:"Incorrect username or password."});
  req.session.regenerate(e=>{if(e)return res.status(500).json({error:"Could not create a session."});req.session.user={username:user.username};res.json({message:"Login successful.",username:user.username});});
 }catch(_e){res.status(500).json({error:"Login failed. Please try again."});}
});
app.get("/api/me",(req,res)=>req.session.user?res.json({username:req.session.user.username}):res.status(401).json({error:"Not signed in."}));
app.post("/api/logout",(req,res)=>req.session.destroy(e=>{
 if(e)return res.status(500).json({error:"Could not log out."});
 res.clearCookie("secure_login.sid",{httpOnly:true,secure:process.env.NODE_ENV==="production",sameSite:"lax"});
 res.json({message:"You have been logged out."});
}));
app.get("*",(_req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log("Secure Login System running on port "+PORT));
