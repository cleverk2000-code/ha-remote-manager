package local.y700.sensevoice

import android.Manifest
import android.app.Activity
import android.os.*
import android.content.*
import android.content.pm.PackageManager
import android.provider.Settings
import android.widget.*
import android.view.Gravity
import java.net.NetworkInterface
import java.net.Inet4Address

fun prefs(c: Context) = c.getSharedPreferences("voice", Context.MODE_PRIVATE)
fun privateIp(s: String): Boolean {
    val p=s.split(".").map { it.toIntOrNull() ?: -1 }
    return p.size==4 && p.all{it in 0..255} && (p[0]==10 || (p[0]==192 && p[1]==168) || (p[0]==172 && p[1] in 16..31))
}
fun localIPs(): String = try {
    NetworkInterface.getNetworkInterfaces().toList().flatMap { it.inetAddresses.toList() }
      .filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }.filter { privateIp(it) }.distinct().joinToString(", ").ifEmpty{"Wi-Fi 연결 확인"}
} catch(e:Exception) {"확인 불가"}

class MainActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var model: TextView
    private val handler=Handler(Looper.getMainLooper())
    private val refresh=object:Runnable{
        override fun run(){
            status.text="서버 상태: "+VoiceService.status+"\nY700 IP: "+localIPs()+" : 10300"
            model.text="현재 모델: "+(prefs(this@MainActivity).getString("active","")?.ifEmpty{"미설치"})+"\n업데이트: "+VoiceService.updateStatus
            handler.postDelayed(this,1000)
        }
    }
    override fun onCreate(b:Bundle?){
        super.onCreate(b)
        val p=prefs(this)
        val scroll=ScrollView(this)
        val body=LinearLayout(this).apply{orientation=LinearLayout.VERTICAL;setPadding(40,42,40,42)}
        scroll.addView(body);setContentView(scroll)
        fun label(s:String,size:Float=16f)=TextView(this).apply{text=s;textSize=size;setPadding(0,12,0,12);body.addView(this)}
        label("Y700 · SenseVoice",26f)
        label("한국어 로컬 STT · Wyoming 10300 · ARM64 INT8")
        status=label("",18f);model=label("")
        label("HA 서버의 내부 IPv4 주소 (접근 허용 IP)")
        val ip=EditText(this).apply{hint="192.168.x.x";setSingleLine(true);setText(p.getString("ha_ip",""));body.addView(this)}
        val boot=CheckBox(this).apply{text="부팅 후 자동 시작";isChecked=p.getBoolean("boot",true);body.addView(this)}
        val awake=CheckBox(this).apply{text="서버 작동 중 절전 방지 (전원 연결 권장)";isChecked=p.getBoolean("awake",true);body.addView(this)}
        fun button(s:String,action:()->Unit){body.addView(Button(this).apply{text=s;setOnClickListener{action()}})}
        fun save():Boolean{
            val a=ip.text.toString().trim()
            if(!privateIp(a)){Toast.makeText(this,"HA 내부 IPv4 주소를 입력하세요.",Toast.LENGTH_LONG).show();return false}
            p.edit().putString("ha_ip",a).putBoolean("boot",boot.isChecked).putBoolean("awake",awake.isChecked).apply();return true
        }
        fun command(a:String){if(save())startForegroundService(Intent(this,VoiceService::class.java).setAction(a))}
        button("시작 / 초기 모델 설치"){command("start")}
        button("모델 업데이트 확인"){command("check")}
        button("새 모델 다운로드 및 적용"){command("update")}
        button("이전 모델로 복원"){command("rollback")}
        button("서버 중지"){p.edit().putBoolean("enabled",false).apply();stopService(Intent(this,VoiceService::class.java))}
        button("배터리 최적화 설정"){startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))}
        label("초기 모델 약 166 MB. 업데이트는 공식 GitHub 모델만 검사하고 SHA-256 검증 후 교체합니다. 네트워크에서 HA IP만 허용합니다. 음성은 저장하지 않습니다. 최초 설치 후 HA의 Wyoming 통합에 Y700 IP와 10300을 등록하세요.")
        if(Build.VERSION.SDK_INT>=33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED)requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS),9)
    }
    override fun onResume(){super.onResume();handler.post(refresh)}
    override fun onPause(){handler.removeCallbacks(refresh);super.onPause()}
}
class BootReceiver:BroadcastReceiver(){
    override fun onReceive(c:Context,i:Intent){
        if(i.action==Intent.ACTION_BOOT_COMPLETED && prefs(c).getBoolean("boot",true) && prefs(c).getBoolean("enabled",false) && privateIp(prefs(c).getString("ha_ip","")?:"")) {
            try{c.startForegroundService(Intent(c,VoiceService::class.java).setAction("start"))}catch(_:Exception){}
        }
    }
}
