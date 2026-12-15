@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, kotlinx.cinterop.BetaInteropApi::class)

package com.btcmedusa.sample

import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSUUID

actual fun newTempDir(): String {
    val dir = NSTemporaryDirectory() + "perseverus-kmp-test-" + NSUUID().UUIDString
    check(NSFileManager.defaultManager.createDirectoryAtPath(dir, true, null, null)) { "couldn't create $dir" }
    return dir
}
