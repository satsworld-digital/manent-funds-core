// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// PBKDF2-HMAC-SHA256 from CommonCrypto: the letter's password key (web/lib/capsule.ts, 600,000
// rounds) in a fraction of a second, where JavaScript takes seconds. Off the JS thread.

import Foundation
import Darwin
import CommonCrypto
import ExpoModulesCore

@ExpoModule("SatsPbkdf2")
public class Pbkdf2Module: Module {
  @JS(.concurrent)
  func pbkdf2Sha256(password: String, salt: String, iterations: Int, length: Int) async throws -> String {
    try derive(password: password, salt: salt, iterations: iterations, length: length, algorithm: CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256))
  }

  @JS(.concurrent)
  func pbkdf2Sha512(password: String, salt: String, iterations: Int, length: Int) async throws -> String {
    try derive(password: password, salt: salt, iterations: iterations, length: length, algorithm: CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512))
  }

  private func derive(password: String, salt: String, iterations: Int, length: Int, algorithm: CCPseudoRandomAlgorithm) throws -> String {
    guard iterations > 0, iterations <= Int(UInt32.max), length > 0, length <= 64 else {
      throw BadInputException()
    }
    guard var pw = Data(base64Encoded: password) else { throw BadInputException() }
    defer { wipe(&pw) }
    guard var s = Data(base64Encoded: salt) else { throw BadInputException() }
    defer { wipe(&s) }
    let passwordLength = pw.count
    let saltLength = s.count
    // Non-null sentinel buffers; logical lengths stay zero for empty inputs.
    if pw.isEmpty { pw.append(0) }
    if s.isEmpty { s.append(0) }
    var out = Data(count: length)
    defer { wipe(&out) }
    let status = pw.withUnsafeBytes { p in
      s.withUnsafeBytes { sp in
        out.withUnsafeMutableBytes { destination in
          CCKeyDerivationPBKDF(
            CCPBKDFAlgorithm(kCCPBKDF2),
            p.bindMemory(to: Int8.self).baseAddress!, passwordLength,
            sp.bindMemory(to: UInt8.self).baseAddress!, saltLength,
            algorithm, UInt32(iterations),
            destination.bindMemory(to: UInt8.self).baseAddress!, length)
        }
      }
    }
    guard status == kCCSuccess else { throw DerivationFailedException(status) }
    // The returned Base64 string necessarily survives; only owned byte buffers
    // are cleared, not all Foundation/JS/bridge copies.
    return out.base64EncodedString()
  }
}

private final class BadInputException: Exception {
  override var reason: String {
    "password and salt must be base64, with at least one round and a key of 1 to 64 bytes"
  }
}

private final class DerivationFailedException: GenericException<Int32> {
  override var reason: String {
    "PBKDF2 failed with CommonCrypto status \(param)"
  }
}

private func wipe(_ data: inout Data) {
  data.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
    if let address = buffer.baseAddress { _ = memset_s(address, buffer.count, 0, buffer.count) }
  }
}
