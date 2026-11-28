# Copyright (c) 2026 Satsworld Digital Limited.
# SPDX-License-Identifier: MPL-2.0
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Compile the native cryptographic function bodies outside Expo.
Not Android/iOS-device or full application acceptance. No network or real keys.
Usage: python3 tests/native-probe.py android|swift
Android/JVM requires KOTLIN_CLASSPATH (compiler + dependencies), JAVA optional.
Swift requires macOS CommonCrypto and swift in PATH.
"""
from pathlib import Path
import json,os,subprocess,sys,tempfile,hashlib,base64
root=Path(__file__).resolve().parents[1]
vectors=json.loads((root/'tests/native-vectors.json').read_text())
for v in vectors:
 assert base64.b64encode(hashlib.pbkdf2_hmac(v['hash'],base64.b64decode(v['password']),base64.b64decode(v['salt']),v['iterations'],v['length'])).decode()==v['expected']
invalid=[('', '',0,32),('', '',-1,32),('', '',1,0),('', '',1,65),('!', '',1,32),('', '!',1,32)]
with tempfile.TemporaryDirectory(prefix='manent-native-probe-') as td:
 t=Path(td)
 if sys.argv[1]=='android':
  s=(root/'mobile/modules/pbkdf2/android/src/main/java/world/sats/pbkdf2/Pbkdf2Module.kt').read_text()
  body=s.split('= withContext(Dispatchers.Default) {',1)[1].rsplit('\n  }',1)[0].replace('return@withContext','return')
  source='''import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
object Base64 {const val NO_WRAP=0;fun decode(s:String,f:Int):ByteArray=java.util.Base64.getDecoder().decode(s);fun encodeToString(b:ByteArray,f:Int):String=java.util.Base64.getEncoder().encodeToString(b)}
fun derive(password:String,salt:String,iterations:Int,length:Int,algorithm:String):String {\n'''+body+'\n}\nfun main(){\n'
  for v in vectors:source+=f'check(derive("{v["password"]}","{v["salt"]}",{v["iterations"]},{v["length"]},"Hmac{v["hash"].upper()}")=="{v["expected"]}")\n'
  for p,s,c,n in invalid:source+=f'check(runCatching {{ derive("{p}","{s}",{c},{n},"HmacSHA256") }}.isFailure)\n'
  source+='println("PASS: 16 vectors and 6 invalid inputs, Android cryptographic body on JVM")\n}\n'
  (t/'Probe.kt').write_text(source);cp=os.environ['KOTLIN_CLASSPATH'];java=os.environ.get('JAVA','java')
  subprocess.run([java,'-cp',cp,'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler','-no-stdlib','-no-reflect','-classpath',cp,str(t/'Probe.kt'),'-d',str(t/'probe.jar')],check=True)
  subprocess.run([java,'-cp',str(t/'probe.jar')+':'+cp,'ProbeKt'],check=True)
 elif sys.argv[1]=='swift':
  s=(root/'mobile/modules/pbkdf2/ios/Pbkdf2Module.swift').read_text();a=s.index('  private func derive(');b=s.index('\n  }\n}',a)+4
  body=s[a:b].replace('private func derive','func derive');helper=s[s.index('\nprivate func wipe'):]
  source='import Foundation\nimport CommonCrypto\nimport Darwin\nstruct BadInputException: Error {}\nstruct DerivationFailedException: Error {init(_ n:Int32){}}\n'+body+helper+'\n'
  for v in vectors:source+=f'assert(try! derive(password:"{v["password"]}",salt:"{v["salt"]}",iterations:{v["iterations"]},length:{v["length"]},algorithm:CCPseudoRandomAlgorithm(kCCPRFHmacAlg{v["hash"].upper()})) == "{v["expected"]}")\n'
  for p,s,c,n in invalid:source+=f'do {{ _ = try derive(password:"{p}",salt:"{s}",iterations:{c},length:{n},algorithm:CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256));fatalError("Invalid input accepted") }} catch {{}}\n'
  source+='print("PASS: 16 vectors and 6 invalid inputs, iOS cryptographic body on macOS CommonCrypto")\n'
  (t/'Probe.swift').write_text(source)
  subprocess.run(['swift','-module-cache-path',str(t/'swift-cache'),str(t/'Probe.swift')],check=True)
 else:raise SystemExit('Use android or swift')
