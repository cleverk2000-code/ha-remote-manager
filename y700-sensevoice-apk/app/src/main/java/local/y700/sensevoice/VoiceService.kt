package local.y700.sensevoice

import android.app.*
import android.content.*
import android.os.*
import com.k2fsa.sherpa.onnx.OfflineRecognizer
import org.json.*
import java.io.*
import java.net.*
import java.util.concurrent.*

class VoiceService:Service(){
    companion object {
        @Volatile var status="중지"
        @Volatile var updateStatus="확인 전"
    }
    private val work=Executors.newSingleThreadExecutor()
    private val network=ThreadPoolExecutor(2,2,0L,TimeUnit.MILLISECONDS,ArrayBlockingQueue<Runnable>(2))
    private val lock=Any()
    @Volatile private var alive=true
    @Volatile private var listener:ServerSocket?=null
    @Volatile private var rec:OfflineRecognizer?=null
    private var wake:PowerManager.WakeLock?=null
    private var current=""
    private fun note():Notification {
        val pi=PendingIntent.getActivity(this,0,Intent(this,MainActivity::class.java),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this,"voice").setSmallIcon(android.R.drawable.ic_btn_speak_now).setContentTitle("Y700 SenseVoice").setContentText(status).setContentIntent(pi).setOngoing(true).build()
    }
    private fun report(s:String){status=s;getSystemService(NotificationManager::class.java).notify(10300,note())}
    override fun onCreate(){
        super.onCreate()
        getSystemService(NotificationManager::class.java).createNotificationChannel(NotificationChannel("voice","로컬 STT 서버",NotificationManager.IMPORTANCE_LOW))
        startForeground(10300,note())
    }
    override fun onBind(i:Intent?)=null
    override fun onStartCommand(i:Intent?,flags:Int,startId:Int):Int {
        val p=prefs(this)
        if(!privateIp(p.getString("ha_ip","")?:"")){stopSelf();return START_NOT_STICKY}
        if(i==null && !p.getBoolean("enabled",false)){stopSelf();return START_NOT_STICKY}
        p.edit().putBoolean("enabled",true).apply()
        if(p.getBoolean("awake",true) && wake==null){wake=getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK,"Y700SenseVoice:server").apply{setReferenceCounted(false);acquire()}}
        if(!p.getBoolean("awake",true)){wake?.let{if(it.isHeld)it.release()};wake=null}
        val action=i?.action?:"start"
        work.execute{
            try{
                if(rec==null){
                    var v=p.getString("active","")?:""
                    if(v.isEmpty()){
                        report("초기 모델 다운로드")
                        val a=try{Models.latest()}catch(_:Exception){Models.initial}
                        Models.install(this,a){updateStatus=it;report(it)};v=a.version
                    }
                    activate(v)
                }
                if(listener==null)startServer()
                if(action=="check" || action=="update"){
                    updateStatus="공식 모델 버전 확인 중"
                    val a=Models.latest()
                    if(a.version<=current)updateStatus="최신 버전 · "+current
                    else if(action=="check")updateStatus="새 모델 "+a.version+" 있음"
                    else{
                        Models.install(this,a){updateStatus=it}
                        activate(a.version);updateStatus="업데이트 완료 · "+current
                        cleanup()
                    }
                }else if(action=="rollback"){
                    val previous=p.getString("previous","")?:""
                    require(previous.isNotEmpty() && previous!=current){"복원 가능한 이전 모델 없음"}
                    activate(previous);updateStatus="이전 모델 복원 완료 · "+current
                }
            }catch(e:Exception){updateStatus="오류: "+(e.message?:"실행 실패");if(rec==null)report(updateStatus)}
        }
        return START_STICKY
    }
    private fun activate(version:String){
        val next=Models.open(this,version)
        try{
            Models.transcribe(next,FloatArray(16000))
            synchronized(lock){
                check(alive)
                val p=prefs(this)
                val old=current.ifEmpty{p.getString("active","")?:""}
                val editor=p.edit().putString("active",version)
                if(old.isNotEmpty() && old!=version)editor.putString("previous",old)
                check(editor.commit())
                val prior=rec;rec=next;current=version;prior?.release()
            }
        }catch(e:Exception){next.release();throw e}
        report("실행 중 · "+version)
    }
    private fun cleanup(){
        val keep=setOf(current,prefs(this).getString("previous",""))
        File(filesDir,"models").listFiles()?.filter{it.isDirectory && it.name.matches(Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}")) && it.name !in keep}?.forEach{it.deleteRecursively()}
    }
    private fun startServer(){
        val socket=ServerSocket();socket.reuseAddress=true;socket.bind(InetSocketAddress("0.0.0.0",10300),8);listener=socket
        Thread({
            try{
                while(alive){
                    val client=socket.accept()
                    if(client.inetAddress.hostAddress!=prefs(this).getString("ha_ip","")){client.close();continue}
                    try{network.execute{client.use{serve(it)}}}catch(_:RejectedExecutionException){client.close()}
                }
            }catch(e:Exception){if(alive)report("서버 오류: "+e.message)}
            finally{listener=null;try{socket.close()}catch(_:Exception){}}
        },"wyoming-listener").apply{isDaemon=true;start()}
    }
    private fun line(input:InputStream):String?{
        val b=ByteArrayOutputStream()
        while(b.size()<8192){val c=input.read();if(c<0)return null;if(c==10)return b.toString("UTF-8");b.write(c)}
        error("Wyoming header too long")
    }
    private fun bytes(input:InputStream,n:Int):ByteArray{
        require(n in 0..1_048_576)
        val a=ByteArray(n);DataInputStream(input).readFully(a);return a
    }
    private fun send(o:OutputStream,type:String,data:JSONObject){
        val b=data.toString().toByteArray(Charsets.UTF_8)
        o.write((JSONObject().put("type",type).put("version","1.7.2").put("data_length",b.size).toString()+"\n").toByteArray(Charsets.UTF_8));o.write(b);o.flush()
    }
    private fun info():JSONObject{
        fun artifact(name:String)=JSONObject().put("name",name).put("attribution",JSONObject().put("name","Sherpa-ONNX / SenseVoice").put("url","https://github.com/k2-fsa/sherpa-onnx")).put("installed",rec!=null).put("description","Y700 Korean local STT").put("version",current)
        val model=artifact("sensevoice-ko").put("languages",JSONArray().put("ko"))
        return JSONObject().put("asr",JSONArray().put(artifact("y700-sensevoice").put("models",JSONArray().put(model)).put("requires_external_vad",true).put("supports_transcript_streaming",false)))
    }
    private fun serve(socket:Socket){
        try{
            socket.soTimeout=30000
            val input=socket.getInputStream().buffered();val output=socket.getOutputStream().buffered()
            var audio=ByteArrayOutputStream();var recording=false
            var count=0
            while(alive && count++<4000){
                val head=JSONObject(line(input)?:return)
                val data=head.optJSONObject("data")?:JSONObject()
                val dn=head.optInt("data_length");require(dn in 0..65536)
                if(dn>0){val d=JSONObject(String(bytes(input,dn),Charsets.UTF_8));for(k in d.keys())data.put(k,d.get(k))}
                val payload=bytes(input,head.optInt("payload_length"))
                when(head.getString("type")){
                    "describe" -> send(output,"info",info())
                    "transcribe" -> {audio=ByteArrayOutputStream();recording=false}
                    "audio-start" -> {
                        require(data.optInt("rate",16000)==16000 && data.optInt("width",2)==2 && data.optInt("channels",1)==1)
                        audio=ByteArrayOutputStream();recording=true
                    }
                    "audio-chunk" -> {
                        require(recording && data.optInt("rate",16000)==16000 && data.optInt("width",2)==2 && data.optInt("channels",1)==1)
                        require(payload.size%2==0 && audio.size()+payload.size<=16000*2*30)
                        audio.write(payload)
                    }
                    "audio-stop" -> {
                        require(recording)
                        val raw=audio.toByteArray()
                        val samples=FloatArray(raw.size/2){j->((raw[j*2].toInt() and 255) or (raw[j*2+1].toInt() shl 8)).toShort()/32768f}
                        val result=synchronized(lock){if(samples.isEmpty())"" else Models.transcribe(rec?:error("Model unavailable"),samples)}
                        send(output,"transcript",JSONObject().put("text",result).put("language","ko"))
                        recording=false;audio=ByteArrayOutputStream()
                    }
                }
            }
        }catch(_:Exception){/* Drop incomplete/invalid requests. No audio or transcript logging. */}
    }
    override fun onDestroy(){
        alive=false;listener?.close();work.shutdownNow();network.shutdownNow()
        synchronized(lock){rec?.release();rec=null}
        wake?.let{if(it.isHeld)it.release()};wake=null
        status="중지";super.onDestroy()
    }
}
