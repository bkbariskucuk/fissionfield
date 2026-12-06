#!/usr/bin/env python3
"""Account-independent updater for Fissionfield and legacy Serpent Studio AppImages.
Linux x86-64, Python 3.8+, optional zsync. Never launches the old/new application.
"""
import argparse
import errno
import fcntl
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPO = "bkbariskucuk/fissionfield"
API = "https://api.github.com/repos/" + REPO + "/releases"
ROOT = "https://github.com/" + REPO + "/releases/download/"
IMAGE = "Fissionfield.AppImage"
MIB = 1024 * 1024
HOSTS = ("github.com","api.github.com","release-assets.githubusercontent.com","objects.githubusercontent.com")
MARKER = re.compile(rb"gh-releases-zsync\|bkbariskucuk\|(?:fissionfield|serpent-studio)\|",re.I)


class Problem(ValueError):
    pass


class Redirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urlsplit(newurl)
        if parts.scheme != 'https' or parts.netloc not in HOSTS:
            raise Problem("Beklenmeyen yönlendirme.")
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def fetch(url, headers=None):
    parts = urlsplit(url)
    if parts.scheme != 'https' or parts.netloc not in HOSTS:
        raise Problem("Beklenmeyen indirme adresi.")
    req = Request(url,headers={'User-Agent':'Fissionfield-Recovery','Accept-Encoding':'identity',**(headers or {})})
    return build_opener(Redirect()).open(req,timeout=35)


def api(suffix):
    with fetch(API+suffix) as r:
        content=r.read(8*MIB+1)
        if len(content)>8*MIB:
            raise Problem("Sürüm yanıtı çok büyük.")
        return json.loads(content)


def latest():
    release=api('/latest')
    tag=release['tag_name']
    if release['draft'] or release['prerelease'] or not re.fullmatch(r'v[0-9]+(?:\.[0-9]+){3}',tag):
        raise Problem("Kararlı sürüm bulunamadı.")
    assets={a['name']:a for a in release['assets'] if a['state']=='uploaded'}
    def asset(name, limit):
        a=assets[name]
        if not re.fullmatch(r'sha256:[0-9a-f]{64}',a.get('digest') or '') or not 0<a['size']<=limit:
            raise Problem("GitHub dosya özeti veya boyutu geçersiz.")
        return (ROOT+tag+'/'+name,a['size'],a['digest'][7:])
    image=asset(IMAGE,1024*MIB)
    delta=asset(IMAGE+'.zsync',8*MIB) if IMAGE+'.zsync' in assets else None
    return tag,image,delta


def known_release(sha):
    # Early builds can lack embedded update metadata. Only accept an exact
    # match to an application asset in the official release history then.
    for page in range(1,11):
        releases=api('?per_page=50&page='+str(page))
        for r in releases:
            for a in r['assets']:
                if a.get('digest')=='sha256:'+sha and (a['name'].endswith('.AppImage') or a['name'] in ('Fissionfield','SerpentStudio')):
                    return True
        if len(releases)<50:
            break
    return False


def fingerprint(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(MIB),b''):
            h.update(chunk)
    return h.hexdigest()


def appimage(path):
    with path.open('rb') as f:
        head=f.read(2*MIB)
    if head[:6]!=b'\x7fELF\x02\x01' or head[8:11]!=b'AI\x02' or head[18:20]!=b'>\0':
        raise Problem("Hedef x86-64 AppImage olmalı. Proje veya girdi dosyası seçmeyin.")
    return bool(MARKER.search(head))


def verify(path,asset):
    if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size!=asset[1] or fingerprint(path)!=asset[2]:
        raise Problem("Boyut veya SHA-256 eşleşmiyor.")


def download(asset,path):
    url,size,_=asset
    with path.open('xb') as out, fetch(url) as response:
        while True:
            chunk=response.read(MIB)
            if not chunk:
                break
            if out.tell()+len(chunk)>size:
                raise Problem("İndirme beklenen boyutu aştı.")
            out.write(chunk)
    verify(path,asset)


def ranges(header,size):
    if not header or not re.fullmatch(r'bytes=\d+-\d+(?:,\s*\d+-\d+)*',header):
        raise Problem("Geçersiz aralık.")
    end=-1
    result=[]
    for field in header[6:].split(','):
        start,last=map(int,field.split('-'))
        last=min(size-1,last)
        if start<=end or start>last:
            raise Problem("Geçersiz aralık.")
        result.append((start,last))
        end=last
    return result


class Bridge(HTTPServer):
    """zsync 0.6.x speaks plain HTTP. Expose only a single resource on loopback.
    Fetch byte ranges upstream over verified HTTPS. Coalesce nearby ranges and
    return multipart responses to zsync even on single-range-only CDNs.
    """
    def __init__(self,asset):
        super().__init__(('127.0.0.1',0),Handler)
        self.url,self.size,_=asset
        self.route='/'+secrets.token_hex(16)
        self.network=0
        self.failed=False
        self.stopped=False
        self.requests=0

    def blocks(self, intervals):
        idx=0
        while idx<len(intervals):
            start,last=intervals[idx]
            j=idx+1
            while j<len(intervals) and intervals[j][0]-last<64*1024 and intervals[j][1]-start<8*MIB:
                last=intervals[j][1]
                j+=1
            self.requests+=1
            length=last-start+1
            if self.stopped or self.requests>1000 or self.network+length>self.size*2:
                raise Problem("Delta aktarım sınırı.")
            with fetch(self.url,{'Range':f'bytes={start}-{last}'}) as r:
                if r.status!=206 or r.headers.get('Content-Range')!=f'bytes {start}-{last}/{self.size}':
                    raise Problem("Sunucu aralık isteğini desteklemiyor.")
                self.url=r.url
                data=r.read(length+1)
                if len(data)!=length:
                    raise Problem("Eksik aralık.")
            self.network+=length
            for a,b in intervals[idx:j]:
                yield a,b,memoryview(data)[a-start:b-start+1]
            idx=j

    def get_request(self):
        sock,addr=super().get_request()
        sock.settimeout(5)
        return sock,addr


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_GET(self):
        server=self.server
        if self.path!=server.route or server.failed or server.stopped:
            self.send_error(404)
            return
        try:
            req=ranges(self.headers.get('Range'),server.size)
            multi=len(req)>1
            boundary='ffrange'
            def cr(a,b):
                return f'bytes {a}-{b}/{server.size}'
            def header(a,b):
                return (f'\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-Range: {cr(a,b)}\r\n\r\n').encode() if multi else b''
            tail=f'\r\n--{boundary}--\r\n'.encode() if multi else b''
            self.send_response(206)
            if multi:
                self.send_header('Content-Type','multipart/byteranges; boundary='+boundary)
            else:
                self.send_header('Content-Range',cr(*req[0]))
            self.send_header('Content-Length',str(sum(b-a+1+len(header(a,b)) for a,b in req)+len(tail)))
            self.send_header('Connection','close')
            self.end_headers()
            for a,b,data in server.blocks(req):
                self.wfile.write(header(a,b))
                self.wfile.write(data)
            self.wfile.write(tail)
        except Exception:
            server.failed=True
        self.close_connection=True


def local_map(content,size,url):
    head,checksums=content.split(b'\n\n',1)
    props=dict(line.split(b': ',1) for line in head.splitlines())
    block=int(props[b'Blocksize'])
    seq,weak,strong=map(int,props[b'Hash-Lengths'].split(b','))
    if (block not in (1024,2048,4096,8192,16384,32768,65536) or int(props[b'Length'])!=size
        or seq not in (1,2) or weak not in (2,3,4) or not 3<=strong<=16
        or len(checksums)!=((size+block-1)//block)*(weak+strong)
        or not re.fullmatch(b'[a-fA-F0-9]{40}',props[b'SHA-1'])):
        raise Problem('Geçersiz zsync haritası.')
    return (f'zsync: 0.6.2\nFilename: candidate\nBlocksize: {block}\nLength: {size}\n'
            f'Hash-Lengths: {seq},{weak},{strong}\nURL: {url}\nSHA-1: ').encode()+props[b'SHA-1']+b'\n\n'+checksums


def delta(seed,asset,control,out):
    tool=shutil.which('zsync',path='/usr/bin:/bin:/usr/local/bin')
    if not tool or not control:
        raise Problem("zsync veya eşleme dosyası yok.")
    mapfile=out.parent/'control.zsync'
    download(control,mapfile)
    with Bridge(asset) as server:
        url=f'http://127.0.0.1:{server.server_port}{server.route}'
        mapfile.write_bytes(local_map(mapfile.read_bytes(),asset[1],url))
        worker=threading.Thread(target=server.serve_forever,daemon=True)
        worker.start()
        try:
            subprocess.run([tool,'-q','-i',str(seed),'-o',str(out),str(mapfile)],cwd=out.parent,
                           env={'PATH':'/usr/bin:/bin','HOME':str(out.parent),'LC_ALL':'C'},
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=240,check=True)
        finally:
            server.stopped=True
            server.shutdown()
            worker.join()
        verify(out,asset)
        print(f'Delta · {server.network+control[1]:,} bayt indirildi (paket {asset[1]:,} bayt).',flush=True)


def stamp(path):
    st=path.lstat()
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


def sync_dir(folder):
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP):
            raise
    finally:
        os.close(fd)


def durable(path,mode):
    path.chmod((mode & 0o777) | 0o100)
    with path.open('rb') as f:
        os.fsync(f.fileno())


def update(target, *, check=False, delta_only=False, full=False):
    selected=target.expanduser().absolute()
    target=selected.resolve(strict=True)
    if not target.is_file():
        raise Problem('Bir AppImage dosyası seçin.')
    with target.open('rb') as handle:
        fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        st=os.fstat(handle.fileno())
        original=stamp(target)
        if original[:2]!=(st.st_dev,st.st_ino):
            raise Problem('Dosya değişti. Tekrar denetleyin.')
        identified=appimage(target)
        old=fingerprint(target)
        tag,asset,control=latest()
        print(f'{target} → {tag}',flush=True)
        if old==asset[2]:
            print('Zaten güncel.')
            return
        if not identified and not known_release(old):
            raise Problem('Bu AppImage Fissionfield olarak tanınmadı.')
        if check:
            print('Güncelleme mevcut. Dosyalar değiştirilmedi.')
            return
        if shutil.disk_usage(target.parent).free<asset[1]+st.st_size+10*MIB:
            raise Problem('Güncelleme ve yedek için yeterli boş alan yok.')
        with tempfile.TemporaryDirectory(prefix='.ff-update-',dir=target.parent) as tmp:
            folder=Path(tmp)
            candidate=folder/'candidate'
            if not full:
                try:
                    print('zsync denetleniyor…',flush=True)
                    delta(target,asset,control,candidate)
                except (OSError,ValueError,KeyError,subprocess.SubprocessError) as err:
                    if delta_only:
                        raise Problem('Delta tamamlanamadı. Kurulum korundu.') from err
                    for f in folder.iterdir():
                        f.unlink()
                    full=True
            if full:
                print('Tam paket indiriliyor…',flush=True)
                download(asset,candidate)
            verify(candidate,asset)
            appimage(candidate)
            durable(candidate,st.st_mode)
            backup=target.with_name(target.name+'.previous-'+old[:12])
            copy=folder/'previous'
            shutil.copyfile(target,copy)
            verify(copy,('',st.st_size,old))
            durable(copy,st.st_mode)
            try:
                os.link(copy,backup)
            except FileExistsError:
                verify(backup,('',st.st_size,old))
            sync_dir(target.parent)
            print(f'Yedek: {backup}',flush=True)
            if selected.resolve(strict=True)!=target or stamp(target)!=original:
                raise Problem('Kurulum işlem sırasında değişti. Üzerine yazılmadı.')
            os.replace(candidate,target)
            sync_dir(target.parent)
            print(f'{tag} kuruldu. Uygulamayı aynı yoldan yeniden açabilirsiniz.')


def discover():
    data=Path(os.environ.get('XDG_DATA_HOME') or Path.home()/'.local/share')
    if not data.is_absolute():
        data=Path.home()/'.local/share'
    dirs=(Path.cwd(),Path.home()/'.local/bin',Path.home()/'Applications',
          data/'fissionfield/application',data/'serpent-studio/application')
    matches=set()
    for folder in dirs:
        if folder.is_dir():
            for p in folder.iterdir():
                if re.fullmatch(r'(?:fissionfield|serpent[.-]?studio)(?:-x86_64|-latest)?(?:\.appimage)?',p.name,re.I) and p.is_file():
                    try:
                        appimage(p)
                    except (Problem,OSError):
                        continue
                    matches.add(p.resolve())
    if len(matches)!=1:
        raise Problem('Tek kurulum seçilemedi. Komuta AppImage dosyasının yolunu ekleyin.')
    return matches.pop()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('appimage',nargs='?',type=Path)
    parser.add_argument('--check',action='store_true',help='Yalnızca denetle')
    method=parser.add_mutually_exclusive_group()
    method.add_argument('--delta-only',action='store_true',help='Tam pakete geçme')
    method.add_argument('--full',action='store_true',help='Tam paketi indir')
    args=parser.parse_args()
    def cancel(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, cancel)
    try:
        update(args.appimage or discover(),check=args.check,delta_only=args.delta_only,full=args.full)
    except KeyboardInterrupt:
        print('İşlem kesildi. Durumu --check ile denetleyin.',file=sys.stderr)
        return 130
    except Exception as exc:
        msg=str(exc) if isinstance(exc,Problem) else type(exc).__name__+' · bağlantıyı, dosya yolunu ve izinleri denetleyin.'
        print(msg,file=sys.stderr)
        return 1
    return 0


if __name__=='__main__':
    sys.exit(main())
