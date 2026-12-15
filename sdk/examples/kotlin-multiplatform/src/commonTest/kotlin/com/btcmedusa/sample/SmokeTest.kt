package com.btcmedusa.sample

import com.btcmedusa.perseverus.AnalyzeOptions
import com.btcmedusa.perseverus.Config
import com.btcmedusa.perseverus.InputRef
import com.btcmedusa.perseverus.Perseverus
import com.btcmedusa.perseverus.PerseverusException
import com.btcmedusa.perseverus.Transport
import com.btcmedusa.perseverus.TransportVerdict
import com.btcmedusa.perseverus.checkTransport
import com.btcmedusa.perseverus.checkTransportAsync
import com.btcmedusa.perseverus.connectAsync
import com.btcmedusa.perseverus.minDecoysPerInput
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Calls the real library through the Kotlin Multiplatform bindings, from
 * common code, so the same test runs on the JVM and on iOS (Kotlin/Native):
 * records, enums with and without fields, errors, lists, optionals, an
 * object, a Kotlin transport called back from the SDK's own threads, and
 * the suspend API. Mirrors scripts/swift-smoke/main.swift. No network: the
 * SDK's requests all go to [FakeServer].
 */
class SmokeTest {
    private fun config(transport: Transport, endpoint: String = ENDPOINT, pinned: String? = SERVER_PUBKEY) =
        Config(endpoint = endpoint, dataDir = newTempDir(), transport = transport, expectedServerPubkey = pinned, provingKeyPath = null)

    private val noInputs = AnalyzeOptions(decoysPerInput = 8u, chainTip = 900_000u)

    @Test
    fun constants() {
        assertEquals(4u, minDecoysPerInput())
    }

    @Test
    fun directToARemoteServerIsRefused() {
        val e = assertFailsWith<PerseverusException.InvalidArgument> {
            Perseverus.connect(config(Transport.Direct, endpoint = "https://example.com", pinned = null))
        }
        assertTrue("localhost" in e.reason, e.reason)
    }

    @Test
    fun mismatchedPinnedKeyIsRefused() {
        assertFailsWith<PerseverusException.Verification> {
            Perseverus.connect(config(Transport.Custom(FakeServer()), pinned = "00".repeat(32)))
        }
    }

    @Test
    fun blockingCallsOverAKotlinTransport() {
        val server = FakeServer()
        Perseverus.connect(config(Transport.Custom(server))).use { sdk ->
            assertEquals(SERVER_PUBKEY, sdk.serverPubkey())
            assertEquals(202610u, sdk.currentMonth())
            assertEquals(0u, sdk.tokenBalance())
            assertTrue(sdk.listPacks().isEmpty())
            assertTrue(sdk.pendingPurchases().isEmpty())
            sdk.forgetCachedGrades()

            // Fewer than 4 decoys is refused before anything is sent.
            val input = InputRef(txid = "11".repeat(32), vout = 0u, blockHeight = 800_000u, valueSats = null)
            assertFailsWith<PerseverusException.InvalidArgument> {
                sdk.analyzeInputs(listOf(input), AnalyzeOptions(decoysPerInput = 3u, chainTip = 900_000u))
            }
            // No inputs: an empty result, no tokens.
            val empty = sdk.analyzeInputs(emptyList(), noInputs)
            assertTrue(empty.reports.isEmpty())
            assertEquals(0u, empty.tokensSpent)
        }
        assertTrue(server.requests > 0, "the SDK sent its requests through the Kotlin transport")
    }

    @Test
    fun suspendCalls() = runTest(timeout = 60.seconds) {
        connectAsync(config(Transport.Custom(FakeServer()))).use { sdk ->
            assertEquals(202610u, sdk.currentMonthAsync())
            assertEquals(0u, sdk.tokenBalanceAsync())
            assertTrue(sdk.listPacksAsync().isEmpty())
            val empty = sdk.analyzeInputsAsync(emptyList(), noInputs)
            assertEquals(0u, empty.tokensSpent)
        }
        assertFailsWith<PerseverusException.Verification> {
            connectAsync(config(Transport.Custom(FakeServer()), pinned = "00".repeat(32)))
        }
    }

    @Test
    fun checkTransportCallsTheTransportFromSeveralThreads() = runTest(timeout = 60.seconds) {
        val server = FakeServer()
        val check = checkTransportAsync(ENDPOINT, server, 8u)
        assertEquals(TransportVerdict.PASS, check.verdict, check.summary)
        assertEquals(8u, check.circuitsTested)
        assertEquals(8u, check.distinctExits)
        assertEquals(16, server.exitRequests)

        assertFailsWith<PerseverusException.InvalidArgument> { checkTransport(ENDPOINT, FakeServer(), 3u) }
    }
}
