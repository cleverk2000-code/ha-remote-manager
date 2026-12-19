const {chromium}=require("playwright");
const fs=require("node:fs"),assert=require("node:assert/strict");
const conf=JSON.parse(fs.readFileSync("/tmp/y700-native-test.json"));
const quote=s=>"'"+s.replace(/'/g,"'\\''")+"'";
const clean=s=>s.replace(/\x1b\][^\x07]*(?:\x07|\x1b\\)/g,"").replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,"").replace(/\r/g,"");
(async()=>{
 const browser=await chromium.launch({headless:true,args:["--no-sandbox"]});
 try{
  const context=await browser.newContext({viewport:{width:1280,height:800}});
  await context.addCookies([{name:"ingress_session",value:conf.cookie,url:conf.origin,secure:true,httpOnly:true,sameSite:"Lax"}]);
  const page=await context.newPage();let data="";
  page.on("websocket",s=>s.on("framereceived",f=>{data=(data+String(f.payload)).slice(-450000)}));
  assert.equal((await page.goto(conf.origin+conf.path,{waitUntil:"domcontentloaded",timeout:40000})).status(),200);
  const input=page.locator(".xterm-helper-textarea").first();await input.waitFor({state:"attached",timeout:30000});await page.waitForTimeout(1000);await input.focus();
  async function cmd(line,ms=2000){data="";await page.keyboard.insertText(line);await page.keyboard.press("Enter");await page.waitForTimeout(ms);return clean(data)}
  const prefix="adb -s "+quote(conf.transport)+" shell ";
  const adb=(line,ms)=>cmd(prefix+quote(line),ms);
  const ident=await adb("getprop ro.serialno; getprop ro.boot.serialno; getprop ro.product.model",2000);
  assert(ident.includes(conf.hardware)&&ident.includes(conf.model),"Tablet identity not verified");
  console.log("ADB_TARGET_VERIFIED");
  const mode=async()=> (await adb("cmd appops get --user current com.iloen.melon SYSTEM_ALERT_WINDOW",1200)).match(/SYSTEM_ALERT_WINDOW:\s*(allow|ignore|deny|default|foreground)/)?.[1]||"unknown";
  async function media(){let s=await adb("dumpsys media_session",2200);let lines=s.split("\n"),i=lines.findIndex(l=>/package=com\.iloen\.melon\b/.test(l));return i<0?-1:Number(lines.slice(i,i+25).join("\n").match(/PlaybackState\s*\{state=(-?\d+)/)?.[1]??-1)}
  async function launch(pkg){await adb("monkey -p "+pkg+" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1",2200)}
  const windowsCmd="dumpsys window windows | grep -E 'Window #[0-9]+|mAttrs=|mOwnerUid=|mHasSurface=|mAppOpVisibility=|mViewVisibility=|isVisible=|isOnScreen='";
  function parseWindows(s){const blocks=s.split(/(?=Window #\d+)/);const native=blocks.filter(b=>b.includes("com.iloen.melon")&&/ty=(?:APPLICATION_OVERLAY|SYSTEM_ALERT|PHONE|SYSTEM_OVERLAY)|type=2038/.test(b));const vis=native.filter(b=>!/mAppOpVisibility=false|mHasSurface=false|isVisible=false|mViewVisibility=0x[48]/.test(b)&&/isVisible=true|mHasSurface=true|mViewVisibility=0x0/.test(b));return {native:native.length,visible:vis.length,lrc:blocks.some(b=>b.includes("Slideshow Lyrics"))}}
  async function readWin(){return parseWindows(await adb(windowsCmd,2200))}
  const safeLabels=new Set(["전체메뉴","메뉴","더보기","설정","고급","플로팅가사","플로팅가사설정","ON","OFF","켜기","끄기","확인","닫기","이전","재생","일시정지","플레이어","뒤로가기"]);
  const norm=s=>s.replace(/\s+/g,"");
  async function ui(){
   const s=await adb("uiautomator dump --compressed /sdcard/y7_float_diag.xml >/dev/null 2>&1 && cat /sdcard/y7_float_diag.xml; rm -f /sdcard/y7_float_diag.xml",7000);
   const i=s.indexOf("<hierarchy"),j=s.lastIndexOf("</hierarchy>");if(i<0||j<i){console.log("UI_DUMP_UNAVAILABLE");return []}
   const xml=s.slice(i,j+12);
   // DOMParser is used only to parse the local Android UI hierarchy response.
   return await page.evaluate(x=>{const doc=new DOMParser().parseFromString(x,"application/xml"),all=[...doc.querySelectorAll("node")];return all.map((n,i)=>({i,parent:all.indexOf(n.parentElement),pkg:n.getAttribute("package"),text:n.getAttribute("text")||"",desc:n.getAttribute("content-desc")||"",id:n.getAttribute("resource-id")||"",bounds:n.getAttribute("bounds")||"",checked:n.getAttribute("checked"),checkable:n.getAttribute("checkable")}))},xml)
  }
  const label=n=>norm((n.text+" "+n.desc).trim());
  const melon=nodes=>nodes.filter(n=>n.pkg==="com.iloen.melon");
  const find=(nodes,labels)=>melon(nodes).find(n=>labels.includes(label(n)));
  function describe(nodes){console.log("MELON_UI_CONTROLS",JSON.stringify(melon(nodes).filter(n=>safeLabels.has(label(n))||/menu|setting|floating|switch|btn_play|btn_pause|toolbar|more|back/i.test(n.id.split("/").pop())).slice(0,30).map(n=>({text:safeLabels.has(label(n))?label(n):"",id:n.id.split("/").pop(),bounds:n.bounds,checked:n.checked}))))}
  async function tap(n){const b=n?.bounds?.match(/\d+/g)?.map(Number);if(!b||b.length!==4)return false;await adb("input tap "+Math.floor((b[0]+b[2])/2)+" "+Math.floor((b[1]+b[3])/2),1900);return true}
  function rowSwitch(nodes){
   const n=find(nodes,["플로팅가사"]);if(!n)return [null,null];
   let currents=[n,nodes[n.parent],nodes[nodes[n.parent]?.parent]].filter(Boolean);
   for(const p of currents){
    const descendants=nodes.filter(e=>{let c=e;for(let step=0;step<5&&c;step++){if(c.i===p.i)return true;c=nodes[c.parent]}return false});if(descendants.length>25)continue;
    let e=descendants.find(e=>e.checkable==="true"||["ON","OFF","켜기","끄기"].includes(label(e)));
    if(e)return [e,e.checked==="true"||["ON","켜기"].includes(label(e))];
   }
   return [n,null]
  }
  async function navigation(){
   await launch("com.iloen.melon");let nodes=await ui();describe(nodes);
   for(let step=0;step<7;step++){
    const [n,on]=rowSwitch(nodes);if(n)return [nodes,n,on];
    let target=find(nodes,["고급","설정"]);
    if(!target&&step===0)target=find(nodes,["전체메뉴","메뉴"]);
    if(!target&&step===0)target=melon(nodes).find(n=>/\/(?:btn_|iv_|button_)?(?:total_)?menu(?:_btn)?$/i.test(n.id));
    if(target){await tap(target);nodes=await ui();describe(nodes);continue}
    if(step>=1){const s=await adb("wm size",1200),m=[...s.matchAll(/(\d+)x(\d+)/g)].pop();if(!m)break;let x=+m[1],y=+m[2];await adb("input swipe "+(x>>1)+" "+Math.floor(y*.8)+" "+(x>>1)+" "+Math.floor(y*.25)+" 350",1300);nodes=await ui();describe(nodes);continue}break
   }return [nodes,null,null]
  }
  const original=await mode(),originalMedia=await media();let started=false,changed=false,enabledPermission=false;
  console.log("STARTING_PERMISSION",original,"STARTING_MEDIA_STATE",originalMedia);
  const foreground=await adb("dumpsys activity activities | grep -m 1 -E 'mResumedActivity|topResumedActivity'",1200);
  try{
   await adb("input keyevent KEYCODE_WAKEUP",1200);
   if(originalMedia!==3){
    await launch("com.iloen.melon");
    if(await media()!==-1)await adb("cmd media_session dispatch play",3000);
    if(await media()!==3){await adb("am broadcast -n local.y700.googlevoice/local.y700.sensevoice.MelonProbeReceiver -a local.y700.googlevoice.MELON_MEDIA_PROBE --es method command --es phrase "+quote("아이유의 좋은 날 틀어 줘"),13000)}
    started=(await media())===3;
   }
   console.log("PLAYBACK_TEST",await media());
   if(await media()===3)await launch("com.bo.fotoo");
   let before=await readWin();console.log("BEFORE",JSON.stringify(before));
   if(before.visible===0){
    const [nodes,n,on]=await navigation();
    if(!n||on===null){console.log("NATIVE_SETTING_NOT_IDENTIFIED");return}
    console.log("NATIVE_SETTING_INITIAL",on);
    if(!on){
     if(original!=="allow"){await adb("cmd appops set --user current com.iloen.melon SYSTEM_ALERT_WINDOW allow",1200);enabledPermission=true}
     changed=await tap(n);const [nn,now]=rowSwitch(await ui());console.log("NATIVE_SETTING_AFTER_TAP",now);
    }
    if(await media()===3)await launch("com.bo.fotoo");
    before=await readWin();console.log("NATIVE_BASELINE",JSON.stringify(before));
   }
   if(before.visible===0||await mode()!=="allow"){console.log("NATIVE_OVERLAY_NOT_VISIBLE_NO_TOGGLE");return}
   const restore="cmd appops set --user current com.iloen.melon SYSTEM_ALERT_WINDOW allow";
   let hidden,after;
   try{
    await adb("cmd appops set --user current com.iloen.melon SYSTEM_ALERT_WINDOW ignore",1800);
    hidden=await readWin();console.log("BLOCKED",JSON.stringify(hidden),"MEDIA_STATE",await media());
   }finally{await adb(restore,1800)}
   after=await readWin();console.log("RESTORED",JSON.stringify(after),"MEDIA_STATE",await media());
   console.log("TOGGLE_WORKED",before.visible>0&&hidden.visible===0&&after.visible>0);
  }finally{
   if(changed){try{const [nodes,n,on]=await navigation();if(n&&on===true)await tap(n);const [,check]=rowSwitch(await ui());console.log("NATIVE_SETTING_RESTORED",check===false)}catch(e){console.log("NATIVE_SETTING_RESTORE_UNCONFIRMED")}}
   if(["allow","ignore","deny","default","foreground"].includes(original)&&await mode()!==original)await adb("cmd appops set --user current com.iloen.melon SYSTEM_ALERT_WINDOW "+original,1000);
   if(started&&await media()===3)await adb("cmd media_session dispatch pause",1000);
   if(foreground.includes("com.bo.fotoo"))await launch("com.bo.fotoo");else if(foreground.includes("com.iloen.melon"))await launch("com.iloen.melon");
   console.log("FINAL_PERMISSION",await mode(),"FINAL_MEDIA_STATE",await media())
  }
 }finally{await browser.close();fs.rmSync("/tmp/y700-native-test.json",{force:true})}
})().catch(e=>{console.log("FAILED",e.name);process.exitCode=1});
