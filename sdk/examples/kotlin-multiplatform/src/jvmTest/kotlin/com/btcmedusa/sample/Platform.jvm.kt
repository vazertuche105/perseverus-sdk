package com.btcmedusa.sample

actual fun newTempDir(): String =
    java.nio.file.Files.createTempDirectory("perseverus-kmp-test").toFile().apply { deleteOnExit() }.path
