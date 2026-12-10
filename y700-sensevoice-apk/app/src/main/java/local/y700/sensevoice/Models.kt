package local.y700.sensevoice

import android.content.Context
import com.k2fsa.sherpa.onnx.*
import org.json.JSONObject
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream
import java.io.*
import java.net.URL
import java.net.HttpURLConnection
import java.security.MessageDigest

data class ModelAsset(val version:String,val url:String,val sha:String,val size:Long)
object Models {
    const val prefix="sherpa-onnx-sense-voice-zh-en-ja-ko-yue-int8-"
    private val pattern=Regex("^"+prefix+"([0-9]{4}-[0-9]{2}-[0-9]{2})\\.tar\\.bz2$")
    val initial=ModelAsset("2025-09-09","https://github.com/k2-fsa/sherpa-onnx/releases/download/asr-models/"+prefix+"2025-09-09.tar.bz2","7305f7905bfcf77fa0b39388a313f3da35c68d971661a65475b56fb2162c8e63",165783878)
    fun latest():ModelAsset {
        val conn=URL("https://api.github.com/repos/k2-fsa/sherpa-onnx/releases/tags/asr-models").openConnection() as HttpURLConnection
        conn.connectTimeout=15000;conn.readTimeout=30000;conn.setRequestProperty("Accept","application/vnd.github+json")
        conn.setRequestProperty("User-Agent","Y700-SenseVoice/1.0")
        try {
            val assets=JSONObject(conn.inputStream.bufferedReader().use{it.readText()}).getJSONArray("assets")
            val found=mutableListOf<ModelAsset>()
            for(i in 0 until assets.length()){
                val a=assets.getJSONObject(i);val n=a.getString("name");val version=pattern.matchEntire(n)?.groupValues?.get(1)?:continue
                val digest=a.optString("digest").removePrefix("sha256:")
                val size=a.optLong("size")
                val url=a.optString("browser_download_url")
                if(digest.matches(Regex("[0-9a-f]{64}")) && size in 1..400_000_000L && url=="https://github.com/k2-fsa/sherpa-onnx/releases/download/asr-models/"+n)
                    found.add(ModelAsset(version,url,digest,size))
            }
            return found.maxByOrNull{it.version}?:error("호환 모델 없음")
        }finally{conn.disconnect()}
    }
    fun directory(c:Context,version:String):File{
        require(version.matches(Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}")))
        return File(File(c.filesDir,"models"),version)
    }
    fun open(c:Context,version:String):OfflineRecognizer {
        val dir=directory(c,version)
        val model=File(dir,"model.int8.onnx");val tokens=File(dir,"tokens.txt")
        require(model.isFile && model.length()>1000000 && tokens.isFile && tokens.length()>0)
        return OfflineRecognizer(config=OfflineRecognizerConfig(modelConfig=OfflineModelConfig(
            senseVoice=OfflineSenseVoiceModelConfig(model=model.absolutePath,language="ko",useInverseTextNormalization=true),
            tokens=tokens.absolutePath,numThreads=3,provider="cpu",modelType="sense_voice",debug=false
        )))
    }
    fun transcribe(r:OfflineRecognizer,samples:FloatArray):String {
        val stream=r.createStream()
        try{stream.acceptWaveform(samples,16000);r.decode(stream);return r.getResult(stream).text.trim()}finally{stream.release()}
    }
    fun install(c:Context,a:ModelAsset,report:(String)->Unit){
        val dest=directory(c,a.version)
        if(dest.isDirectory && File(dest,"model.int8.onnx").isFile && File(dest,"tokens.txt").isFile)return
        val parent=dest.parentFile!!;parent.mkdirs()
        require(parent.usableSpace>a.size*3){"저장공간 부족"}
        val staging=File(parent,"stage-"+a.version);staging.deleteRecursively();staging.mkdirs()
        val archive=File(staging,"model.tar.bz2")
        try{
            val conn=URL(a.url).openConnection() as HttpURLConnection
            conn.connectTimeout=20000;conn.readTimeout=45000;conn.instanceFollowRedirects=true
            val md=MessageDigest.getInstance("SHA-256");var total=0L;var last=-1
            try{
                conn.inputStream.use{input->archive.outputStream().use{output->
                    val buf=ByteArray(65536)
                    while(true){
                        if(Thread.currentThread().isInterrupted)throw InterruptedIOException("취소")
                        val n=input.read(buf);if(n<0)break
                        total+=n;require(total<=a.size){"모델 크기 불일치"};md.update(buf,0,n);output.write(buf,0,n)
                        val pct=(total*100/a.size).toInt();if(pct/5!=last){last=pct/5;report("다운로드 "+pct+"%")}
                    }
                }}
            }finally{conn.disconnect()}
            require(total==a.size && md.digest().joinToString(""){"%02x".format(it)}==a.sha){"SHA-256 또는 크기 불일치"}
            report("모델 무결성 확인 · 압축 해제")
            val seen=mutableSetOf<String>()
            TarArchiveInputStream(BZip2CompressorInputStream(archive.inputStream().buffered())).use{tar->
                while(true){
                    val e=tar.nextTarEntry?:break
                    val name=e.name.substringAfterLast("/")
                    if(name !in setOf("model.int8.onnx","tokens.txt"))continue
                    require(e.isFile && !e.isSymbolicLink && !e.isLink && seen.add(name))
                    require(e.size in 1..400_000_000L)
                    File(staging,name).outputStream().use{out->tar.copyTo(out)}
                }
            }
            require(seen.size==2)
            archive.delete()
            if(dest.exists())dest.deleteRecursively()
            check(staging.renameTo(dest)){"모델 저장 실패"}
        }finally{staging.deleteRecursively()}
    }
}
