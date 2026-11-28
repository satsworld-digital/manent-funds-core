// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package world.sats.pbkdf2

import android.util.Base64
import io.github.expo.modules.v2.ExpoModule
import io.github.expo.modules.v2.JS
import io.github.expo.modules.v2.Module
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

// PBKDF2-HMAC-SHA256 with javax.crypto's HMAC: the letter's password key (web/lib/capsule.ts,
// 600,000 rounds) off the JS thread. The rounds are written out (RFC 8018) rather than using
// PBKDF2WithHmacSHA256, whose char[] password would not take the raw bytes the web code passes.
@ExpoModule("SatsPbkdf2")
class Pbkdf2Module : Module() {
  @JS
  suspend fun pbkdf2Sha256(password: String, salt: String, iterations: Int, length: Int): String = derive(password, salt, iterations, length, "HmacSHA256")

  @JS
  suspend fun pbkdf2Sha512(password: String, salt: String, iterations: Int, length: Int): String = derive(password, salt, iterations, length, "HmacSHA512")

  private suspend fun derive(password: String, salt: String, iterations: Int, length: Int, algorithm: String): String = withContext(Dispatchers.Default) {
    require(iterations > 0 && length in 1..64) { "at least one round and a key of 1 to 64 bytes" }
    var pw = ByteArray(0)
    var s = ByteArray(0)
    var emptyKey = ByteArray(0)
    val out = ByteArray(length)
    try {
      pw = Base64.decode(password, Base64.NO_WRAP)
      s = Base64.decode(salt, Base64.NO_WRAP)
      // HMAC pads a short key with zeros: empty and one zero byte are equivalent.
      // SecretKeySpec rejects an empty array, so use that equivalent key only here.
      emptyKey = if (pw.isEmpty()) byteArrayOf(0) else ByteArray(0)
      val mac = Mac.getInstance(algorithm)
      mac.init(SecretKeySpec(if (pw.isEmpty()) emptyKey else pw, algorithm))
      var block = 1
      var pos = 0
      while (pos < length) {
        var u = ByteArray(0)
        var t = ByteArray(0)
        try {
          mac.update(s)
          mac.update(byteArrayOf((block ushr 24).toByte(), (block ushr 16).toByte(), (block ushr 8).toByte(), block.toByte()))
          u = mac.doFinal()
          t = u.copyOf()
          for (i in 1 until iterations) {
            val next = mac.doFinal(u)
            u.fill(0)
            u = next
            for (j in t.indices) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
          }
          val n = minOf(t.size, length - pos)
          System.arraycopy(t, 0, out, pos, n)
          pos += n
          block++
        } finally {
          u.fill(0)
          t.fill(0)
        }
      }
      return@withContext Base64.encodeToString(out, Base64.NO_WRAP)
    } finally {
      // Best effort for buffers we own; JVM/provider copies and returned strings
      // cannot be guaranteed erased by this module.
      pw.fill(0)
      s.fill(0)
      emptyKey.fill(0)
      out.fill(0)
    }
  }
}
