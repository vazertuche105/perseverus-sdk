package com.btcmedusa.perseverus.kmpcheck

import com.btcmedusa.perseverus.PerseverusException
import com.btcmedusa.perseverus.PerseverusTransport
import com.btcmedusa.perseverus.TransportException
import com.btcmedusa.perseverus.TransportRequest
import com.btcmedusa.perseverus.TransportResponse
import com.btcmedusa.perseverus.TransportVerdict
import com.btcmedusa.perseverus.checkTransport
import com.btcmedusa.perseverus.checkTransportAsync
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

// Runs on the JVM and on the iOS simulator. checkTransport needs no server: it
// asks the transport for each circuit's exit, so a fake transport is enough to
// exercise the whole bridge: records, lists, byte arrays, enums, errors in both
// directions, Rust calling Kotlin from several threads at once, and async calls.

private const val ENDPOINT = "https://api.example.test"

/** Answers the exit check locally, with one stable "exit" per circuit tag: what working isolation looks like. */
private class FakeTor : PerseverusTransport {
    override fun send(request: TransportRequest): TransportResponse {
        check(request.url == "$ENDPOINT/v1/transport/exit") { "unexpected request ${request.url}" }
        val n = request.circuit.fold(0) { acc, c -> (acc * 31 + c.code) and 0xffff } % 250
        return TransportResponse(200u, emptyList(), """{"exit_ip":"198.51.100.$n"}""".encodeToByteArray())
    }
}

/** Fails every request the way a wallet's Tor client would. */
private class BrokenTor : PerseverusTransport {
    override fun send(request: TransportRequest): TransportResponse =
        throw TransportException.Failed("no circuit")
}

class KmpSmokeTest {
    @Test
    fun checkTransportCallsKotlinFromRustThreads() {
        // Up to 8 tags run in parallel, each on its own Rust thread.
        val r = checkTransport(ENDPOINT, FakeTor(), 8u)
        assertEquals(8u, r.circuitsTested)
        assertEquals(TransportVerdict.PASS, r.verdict, r.summary)
    }

    @Test
    fun checkTransportAsyncResumesTheCoroutine() = runTest {
        val r = checkTransportAsync(ENDPOINT, FakeTor(), 4u)
        assertEquals(4u, r.circuitsTested)
        assertEquals(TransportVerdict.PASS, r.verdict, r.summary)
    }

    @Test
    fun rustErrorsBecomeKotlinExceptions() {
        // Below the minimum of 4 circuits.
        assertFailsWith<PerseverusException> { checkTransport(ENDPOINT, FakeTor(), 2u) }
    }

    @Test
    fun transportExceptionsReachRustAndComeBack() = runTest {
        val e = assertFailsWith<PerseverusException> { checkTransportAsync(ENDPOINT, BrokenTor(), 4u) }
        assertTrue("no circuit" in (e.message ?: ""), "message: ${e.message}")
    }
}
