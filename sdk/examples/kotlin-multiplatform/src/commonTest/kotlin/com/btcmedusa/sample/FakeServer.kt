package com.btcmedusa.sample

import com.btcmedusa.perseverus.Header
import com.btcmedusa.perseverus.PerseverusTransport
import com.btcmedusa.perseverus.TransportRequest
import com.btcmedusa.perseverus.TransportResponse
import kotlinx.atomicfu.atomic

const val SERVER_PUBKEY = "641946251b0dd34a770b6a567cc393c281ee15c28e2a44743e24a1aeb1f8d695"
const val ENDPOINT = "https://api.example.test"

/**
 * A wallet transport, written in Kotlin, that answers the SDK itself instead
 * of going to the network: `GET /v1/meta` with a stand-in server's metadata,
 * and `GET /v1/transport/exit` with one exit per circuit tag (what working
 * Tor isolation looks like). Everything else is a 404.
 *
 * The SDK calls `send` from its own threads, several at once during
 * `checkTransport`, so this keeps no state but atomic counters.
 */
class FakeServer : PerseverusTransport {
    private val calls = atomic(0)
    private val exitCalls = atomic(0)
    val requests: Int get() = calls.value
    val exitRequests: Int get() = exitCalls.value

    override fun send(request: TransportRequest): TransportResponse {
        calls.incrementAndGet()
        val path = request.url.removePrefix(ENDPOINT)
        return when {
            request.method == "GET" && path == "/v1/meta" -> json(
                200,
                """{"api_version":"1.0","min_client_version":"0.0.0","server_pubkey_hex":"$SERVER_PUBKEY","current_month":202610}""",
            )
            request.method == "GET" && path == "/v1/transport/exit" -> {
                exitCalls.incrementAndGet()
                json(200, """{"exit_ip":"exit-${request.circuit}"}""")
            }
            else -> json(404, """{"error":{"code":"not_found","message":"stand-in"}}""")
        }
    }

    private fun json(status: Int, body: String) = TransportResponse(
        status = status.toUShort(),
        headers = listOf(Header("Content-Type", "application/json")),
        body = body.encodeToByteArray(),
    )
}
