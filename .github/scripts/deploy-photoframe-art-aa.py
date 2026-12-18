"""In-place PhotoFrame artwork captions and safe Chicago links. No private data leaves HA."""
import base64, hashlib, io, json, os, re, sys, tarfile, time, urllib.request, urllib.error
from urllib.parse import urlsplit
import websocket
from PIL import Image

BUNDLE = {"caption.txt":"def _art_outline_mask(text, size, anchor):\n    \"\"\"Render the existing two-pixel black outline on the same 4x glyph grid.\"\"\"\n    scale = 4\n    stroke = 2 * scale\n    font = _font(size * scale, True)\n    left, top, right, bottom = font.getbbox(text, anchor=anchor, stroke_width=stroke)\n    l, t = left // scale - 2, top // scale - 2\n    r, b = (right + scale - 1) // scale + 2, (bottom + scale - 1) // scale + 2\n    mask = Image.new(\"L\", ((r-l)*scale, (b-t)*scale))\n    ImageDraw.Draw(mask).text((-l*scale, -t*scale), text, font=font, fill=255,\n                              anchor=anchor, stroke_width=stroke, stroke_fill=255)\n    mask = mask.resize((r-l, b-t), Image.Resampling.BOX)\n    return mask.point(lambda v: 255 if v >= 112 else 0), l, t\n\n\n","render.awk":"index($0,\"def render_art(image_bytes\")==1 {\n  while ((getline line < helper)>0) print line\n  close(helper); inserted++; print; next\n}\n$0 == \"            kwargs = dict(font=_font(sz, True), anchor=a, fill=255)\" {\n  if ((getline line)<=0 || line != \"            fd.text((x,y), s, **kwargs)\") exit 43\n  if ((getline line)<=0 || line != \"            if not opaque:\") exit 43\n  if ((getline line)<=0 || line != \"                od.text((x,y), s, stroke_width=2, stroke_fill=255, **kwargs)\") exit 43\n  print \"            mask, left, top = _info_glyph_mask(s, sz, True, a)\"\n  print \"            fills.paste(255, (x+left,y+top), mask)\"\n  print \"            if not opaque:\"\n  print \"                mask, left, top = _art_outline_mask(s, sz, a)\"\n  print \"                outlines.paste(255, (x+left,y+top), mask)\"\n  replaced++; next\n}\n{print}\nEND {if(inserted!=1 || replaced!=1) exit 42}\n","main.awk":"index($0,\"payload[key]=[{k:i.get(k) for k in\") && index($0,\"source_url\") && index($0,\"for i in payload[key]]\") {\n  print \"                source_rows=payload[key]\"\n  print\n  print \"                for row,item in zip(payload[key],source_rows):\"\n  print \"                    image_url=item.get(\\\"image_url\\\")\"\n  print \"                    if isinstance(image_url,str) and re.fullmatch(r\\\"https://www\\\\.artic\\\\.edu/iiif/2/[0-9a-f-]{32,36}/full/843,/0/default\\\\.jpg\\\",image_url):\"\n  print \"                        row[\\\"image_url\\\"]=image_url\"\n  replaced++; next\n}\n{print}\nEND {if(replaced!=1) exit 42}\n","jshelper.txt":"// Only canonical public images (or the official artwork detail fallback).\nfunction artworkLink(item){\n const image=item.image_url;\n if(typeof image===\"string\"&&/^https:\\/\\/www\\.artic\\.edu\\/iiif\\/2\\/[0-9a-f-]{32,36}\\/full\\/843,\\/0\\/default\\.jpg$/.test(image))return image;\n const source=item.source_url;\n if(typeof source===\"string\"&&/^https:\\/\\/www\\.artic\\.edu\\/artworks\\/[0-9]+$/.test(source))return source;\n return null;\n}\nfunction listArtworks(items,slots){\n const el=$(\"artworks\");el.replaceChildren();\n if(!items.length){list(\"artworks\",[],\"아직 선정된 작품이 없습니다.\");return;}\n for(const [i,item] of items.entries()){\n  const li=document.createElement(\"li\");\n  const href=artworkLink(item);\n  const title=document.createElement(href?\"a\":\"strong\");\n  title.className=\"artwork-title\";title.textContent=item.title||\"제목 없음\";\n  if(href){title.href=href;title.target=\"_blank\";title.rel=\"noopener noreferrer\";title.referrerPolicy=\"no-referrer\";title.title=\"시카고 미술관 원본 보기\";}\n  li.append(document.createTextNode(time(slots?.[i])+\"　\"),title,document.createTextNode(\" · \"+(item.artist||\"\")+(item.reason?\" — \"+item.reason:\"\")));\n  el.appendChild(li);\n }\n}\n","js.awk":"$0==\"function paint(){\" {\n  while ((getline line < helper)>0) print line\n  close(helper); inserted++; print; next\n}\nindex($0,\"list(\\\"artworks\\\",state.artwork.map(\")>0 {\n  print \" listArtworks(state.artwork,state.slot_times);\"; replaced++; next\n}\n{print}\nEND {if(inserted!=1 || replaced!=1) exit 42}\n","css.txt":"\n/* Today’s selected artwork titles alone are emphasized and linked. */\n.artwork-title{font-weight:750}a.artwork-title{color:var(--primary);text-decoration:underline;text-underline-offset:3px}a.artwork-title:hover{color:var(--txt)}\n","apply.sh":"#!/bin/sh\nset -eu\ndst=\"$1\"\nwork=\"$2\"\ntest -d \"$dst/src/web\"\ngrep -q '^version: \"0.1.22\"$' \"$dst/config.yaml\"\ngrep -q 'def _info_glyph_mask' \"$dst/src/render.py\"\n! grep -q 'def _art_outline_mask' \"$dst/src/render.py\"\n! grep -q 'function artworkLink(' \"$dst/src/web/app.js\"\nawk -v helper=\"$work/caption.txt\" -f \"$work/render.awk\" \"$dst/src/render.py\" > \"$work/render.next\"\nawk -f \"$work/main.awk\" \"$dst/src/main.py\" > \"$work/main.next\"\nawk -v helper=\"$work/jshelper.txt\" -f \"$work/js.awk\" \"$dst/src/web/app.js\" > \"$work/app.next\"\ntest -s \"$work/render.next\" && test -s \"$work/main.next\" && test -s \"$work/app.next\"\ngrep -q 'def _art_outline_mask' \"$work/render.next\"\ngrep -q 'row\\[\"image_url\"\\]=image_url' \"$work/main.next\"\ngrep -q 'listArtworks(state.artwork,state.slot_times);' \"$work/app.next\"\nmv \"$work/render.next\" \"$dst/src/render.py\"\nmv \"$work/main.next\" \"$dst/src/main.py\"\nmv \"$work/app.next\" \"$dst/src/web/app.js\"\ncat \"$work/css.txt\" >> \"$dst/src/web/style.css\"\nsed 's/^version: \"0.1.22\"$/version: \"0.1.23\"/' \"$dst/config.yaml\" > \"$work/config.next\"\ngrep -q '^version: \"0.1.23\"$' \"$work/config.next\"\nmv \"$work/config.next\" \"$dst/config.yaml\"\n"}
TARGET = "0.1.23"
ALLOWED = ("0.1.22",)
SLUG = "local_photoframe"

def package():
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w:gz") as tar:
        for name, content in BUNDLE.items():
            raw=content.encode()
            entry=tarfile.TarInfo(name); entry.size=len(raw); entry.mode=0o600
            tar.addfile(entry,io.BytesIO(raw))
    return f.getvalue()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def main():
    uri=urlsplit(os.environ["HA_URL"].strip())
    token=os.environ["HA_TOKEN"].strip()
    assert token and uri.scheme=="https" and uri.hostname and not (uri.username or uri.password or uri.query or uri.fragment) and uri.path in ("","/"), "Invalid HA origin"
    origin="https://"+uri.netloc
    wsorigin="wss://"+uri.netloc
    sock=websocket.create_connection(wsorigin+"/api/websocket",timeout=20,redirect_limit=0)
    term=None
    try:
        assert json.loads(sock.recv()).get("type")=="auth_required"
        sock.send(json.dumps({"type":"auth","access_token":token}))
        assert json.loads(sock.recv()).get("type")=="auth_ok","HA authentication denied"
        serial=0
        def call(typ,**params):
            nonlocal serial
            serial+=1
            sock.send(json.dumps({"id":serial,"type":typ,**params}))
            answer=json.loads(sock.recv())
            if answer.get("id")!=serial or not answer.get("success"):
                raise RuntimeError("HA request failed: "+str(answer.get("error",{}).get("code","unexpected_response")))
            return answer["result"]
        def supervisor(endpoint,method="get",timeout=30):
            sock.settimeout(timeout+15)
            result=call("supervisor/api",endpoint=endpoint,method=method,timeout=timeout)
            return result.get("data",result)
        op=urllib.request.build_opener(NoRedirect())
        def connect_ingress(slug,info):
            path=info.get("ingress_entry","").rstrip("/")+"/"
            assert re.fullmatch(r"/api/hassio_ingress/[A-Za-z0-9_-]+/",path),"Unexpected ingress path"
            try: sess=call("hassio/ingress/session",slug=slug)["session"]
            except RuntimeError: sess=supervisor("/ingress/session","post",30)["session"]
            assert re.fullmatch(r"[A-Za-z0-9_.~-]+",sess)
            return path,"ingress_session="+sess
        def admin(path,cookie,suffix,payload=None,csrf=None):
            headers={"Cookie":cookie}
            if payload is not None:
                headers.update({"Content-Type":"application/json","X-PhotoFrame-Request":csrf})
            req=urllib.request.Request(origin+path+suffix,data=payload,headers=headers)
            with op.open(req,timeout=30) as response:
                assert response.status==200
                return response.read(1500000)
        before=supervisor("/addons/"+SLUG+"/info")
        version=before.get("version")
        print("BEFORE_VERSION",version if version in ALLOWED+(TARGET,) else "unexpected","STATE",before.get("state"),flush=True)
        assert version in ALLOWED and before.get("state")=="started","Unexpected production version/state; no changes"
        oldpath,oldcookie=connect_ingress(SLUG,before)
        old=json.loads(admin(oldpath,oldcookie,"api/state"))
        oldpng=admin(oldpath,oldcookie,"api/preview.png")
        oldsent=old.get("seeed",{}).get("last_sent")
        oldenabled=old.get("seeed",{}).get("enabled") is True
        info=supervisor("/addons/core_ssh/info")
        assert info.get("state")=="started" and info.get("ingress"),"Existing Terminal ingress unavailable"
        path,cookie=connect_ingress("core_ssh",info)
        assert b"ttyd" in admin(path,cookie,"").lower(),"Unknown terminal client"
        auth=json.loads(admin(path,cookie,"token")).get("token","")
        assert isinstance(auth,str) and len(auth)<1024
        term=websocket.create_connection(wsorigin+path+"ws",timeout=20,redirect_limit=0,cookie=cookie,origin=origin,subprotocols=["tty"])
        term.send_binary(json.dumps({"AuthToken":auth,"columns":180,"rows":24}).encode())
        def send(line):
            assert len(line)<=900 and "\r" not in line and "\n" not in line
            term.send_binary(b"0"+line.encode("ascii")+b"\r")
        def wait(mark,timeout=35):
            deadline=time.monotonic()+timeout; buf=b""
            while time.monotonic()<deadline:
                term.settimeout(max(.2,deadline-time.monotonic()))
                raw=term.recv()
                if isinstance(raw,str): raw=raw.encode()
                if not raw: break
                if raw[:1]==b"0":
                    buf=(buf+raw[1:])[-8192:]
                    if mark.encode() in buf: return
            raise RuntimeError("Terminal did not return expected result")
        send("dst=/local_apps/photoframe_app; test -d \"$dst\" && test ! -L \"$dst\" && grep -q '^version: \""+version+"\"$' \"$dst/config.yaml\" && test -z \"$(find \"$dst\" -type l -print -quit)\" && stage=$(mktemp -d /local_apps/.pf-art-aa.XXXXXXXX) && printf '\\nPF%s\\n' READY")
        wait("PFREADY")
        pkg=package(); encoded=base64.b64encode(pkg).decode()
        for offset in range(0,len(encoded),640):
            block=encoded[offset:offset+640]
            marker="PFCHUNK"+str(offset)
            send("test -n \"$stage\" && printf '%s' '"+block+"' >> \"$stage/patch.b64\" && printf '\\nPF%s\\n' "+marker[2:])
            wait(marker)
        send("test -n \"$stage\" && base64 -d \"$stage/patch.b64\" > \"$stage/patch.tgz\" && printf '%s  %s\\n' '"+hashlib.sha256(pkg).hexdigest()+"' \"$stage/patch.tgz\" | sha256sum -c >/dev/null && tar -xzf \"$stage/patch.tgz\" -C \"$stage\" && mkdir \"$stage/new\" && cp -a \"$dst/.\" \"$stage/new/\" && printf '\\nPF%s\\n' COPIED")
        wait("PFCOPIED",60)
        send("test -n \"$stage\" && sh \"$stage/apply.sh\" \"$stage/new\" \"$stage\" && printf '\\nPF%s\\n' PATCHED")
        wait("PFPATCHED")
        backup="/config/.photoframe-source-before-art-aa-"+os.environ["GITHUB_RUN_ID"]+".tgz"
        send("test -n \"$stage\" && test ! -e '"+backup+"' && (umask 077; set -C; tar -czf - -C /local_apps photoframe_app > '"+backup+"') && chmod 755 \"$stage/new\" && mv \"$dst\" \"$stage/old\" && (mv \"$stage/new\" \"$dst\" || { mv \"$stage/old\" \"$dst\"; false; }) && printf '\\nPF%s\\n' STAGED")
        wait("PFSTAGED",120)
        print("SOURCE_BACKED_UP_AND_PATCHED",flush=True)
        # Source backup remains available. Remove transient copied old source.
        send("test -n \"$stage\" && case \"$stage\" in /local_apps/.pf-art-aa.*) rm -rf -- \"$stage\" && printf '\\nPF%s\\n' CLEAN;; esac")
        wait("PFCLEAN",90)
        # Also remove only the previous failed cleanup's copied source, when its exact backup exists.
        send("if test -f /config/.photoframe-source-before-info-aa-50405056954.tgz; then for p in /local_apps/.pf-info-aa.*; do if test -d \"$p/old\" && test ! -L \"$p\" && grep -q '^version: \"0.1.20\"$' \"$p/old/config.yaml\"; then rm -rf -- \"$p\"; fi; done; fi; printf '\\nPF%s\\n' OLD_CLEAN")
        wait("PFOLD_CLEAN",60)
        term.close(); term=None
        supervisor("/store/reload","post",100)
        store=supervisor("/store/addons/"+SLUG)
        assert store.get("version_latest")==TARGET or store.get("version")==TARGET,"New version not detected"
        supervisor("/store/addons/"+SLUG+"/update","post",600)
        after=supervisor("/addons/"+SLUG+"/info")
        assert after.get("version")==TARGET,"Update not installed"
        assert after.get("network")==before.get("network") and after.get("boot")==before.get("boot"),"Unexpected app settings change"
        if after.get("state")!="started":
            supervisor("/addons/"+SLUG+"/start","post",90)
            after=supervisor("/addons/"+SLUG+"/info")
        assert after.get("state")=="started"
        print("HA_APP_VERSION",TARGET,"RUNNING",flush=True)
        apppath,appcookie=connect_ingress(SLUG,after)
        state=None
        for _ in range(50):
            try:
                state=json.loads(admin(apppath,appcookie,"api/state"))
                if state.get("session"): break
            except (OSError,ValueError): pass
            time.sleep(3)
        assert state and state.get("session"),"Updated admin endpoint unavailable"
        assert (state.get("seeed",{}).get("enabled") is True)==oldenabled,"Existing delivery setting changed"
        # Never override the programmed display mode just to test the artwork.
        js=admin(apppath,appcookie,"app.js")
        css=admin(apppath,appcookie,"style.css")
        assert b"function artworkLink(" in js and b"listArtworks(state.artwork,state.slot_times)" in js
        assert b".artwork-title{font-weight:750}" in css
        print("ARTWORK_TITLE_LINK_UI_VERIFIED",flush=True)
        for _ in range(55):
            state=json.loads(admin(apppath,appcookie,"api/state"))
            artwork=state.get("artwork",[])
            image_links=sum(isinstance(x.get("image_url"),str) and re.fullmatch(r"https://www\.artic\.edu/iiif/2/[0-9a-f-]{32,36}/full/843,/0/default\.jpg",x["image_url"]) is not None for x in artwork)
            if artwork and image_links==len(artwork): break
            time.sleep(3)
        else: raise RuntimeError("Today's artwork image links not fully verified")
        print("OFFICIAL_IMAGE_LINKS",image_links,"OF",len(artwork),flush=True)
        assert state["settings"]["schedule"]==old["settings"]["schedule"],"Display schedule changed"
        for _ in range(45):
            state=json.loads(admin(apppath,appcookie,"api/state"))
            png=admin(apppath,appcookie,"api/preview.png")
            mode=state.get("published_mode")
            if mode in ("info","art") and mode==state.get("mode") and png:
                with Image.open(io.BytesIO(png)) as im:
                    assert im.format=="PNG" and im.size==(800,480)
                break
            time.sleep(3)
        else: raise RuntimeError("Current scheduled image is not ready")
        print("CURRENT_PNG_VERIFIED",mode,"800x480",flush=True)
        if mode=="art":
            print("ART_MODE_ACTIVE",flush=True)
            if oldenabled:
                for _ in range(42):
                    state=json.loads(admin(apppath,appcookie,"api/state"))
                    seeed=state.get("seeed",{})
                    if seeed.get("mode")=="art" and seeed.get("last_sent") and seeed["last_sent"]!=oldsent:
                        print("SENSECRAFT_ART_SEND_ACCEPTED",flush=True)
                        break
                    time.sleep(10)
                else: raise RuntimeError("Artwork send acceptance not verified")
        else:
            print("ART_CAPTIONS_INSTALLED_NEXT_SCHEDULED_ART_SLOT",flush=True)
        print("UPDATE_COMPLETE",flush=True)
    finally:
        if term: term.close()
        sock.close()

if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("FAILED",type(exc).__name__,str(exc) if isinstance(exc,(AssertionError,RuntimeError)) else "",flush=True)
        sys.exit(1)
