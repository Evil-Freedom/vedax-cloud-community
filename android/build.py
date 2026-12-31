"""仅依赖 JDK 17 和 Android SDK。生成未签名的独立候选 APK。"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

BASE = Path(__file__).resolve().parent
ROOT = BASE.parent
sdk = Path(os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT', ''))
tools = sdk / 'build-tools' / os.environ.get('VC_BUILD_TOOLS', '36.0.0')
api = sdk / 'platforms' / os.environ.get('VC_PLATFORM', 'android-35') / 'android.jar'
out = ROOT / 'build' / 'community-unsigned.apk'
exe = '.exe' if os.name == 'nt' else ''


def tool(*args):
    subprocess.run([str(arg) for arg in args], check=True)


def build():
    if not api.is_file() or not (tools / 'lib/d8.jar').is_file():
        raise SystemExit('需要设置 ANDROID_HOME 并安装 SDK Platform 35、Build Tools 36.0.0')
    out.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        classes = work / 'classes'
        classes.mkdir()
        test = work / 'test'
        test.mkdir()
        tool('javac','-encoding','UTF-8','--release','11','-d',test,BASE/'Origin.java',ROOT/'tests/OriginTest.java')
        tool('java','-cp',test,'app.vedax.community.OriginTest')
        tool('javac','-encoding','UTF-8','--release','11','-g:none','-classpath',api,'-d',classes,
             BASE/'Origin.java',BASE/'CloudActivity.java')
        tool('java','-cp',tools/'lib/d8.jar','com.android.tools.r8.D8','--release','--lib',api,
             '--min-api','26','--output',work,*sorted(classes.rglob('*.class')))
        raw = work / 'base.apk'
        tool(tools/('aapt2'+exe),'link','-I',api,'--manifest',BASE/'AndroidManifest.xml','-o',raw)
        with zipfile.ZipFile(raw,'a') as apk:
            apk.write(work/'classes.dex', 'classes.dex')
        aligned = work/'aligned.apk'
        align = tools/('zipalign'+exe)
        tool(align,'-f','4',raw,aligned)
        tool(align,'-c','4',aligned)
        with zipfile.ZipFile(aligned) as apk:
            if apk.testzip() or not apk.read('classes.dex').startswith(b'dex\n'):
                raise ValueError('invalid dex')
        shutil.copyfile(aligned, out)
    print(out.name, out.stat().st_size, 'bytes (unsigned)')


if __name__ == '__main__':
    build()
