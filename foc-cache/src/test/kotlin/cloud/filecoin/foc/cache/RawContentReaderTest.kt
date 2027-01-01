package cloud.filecoin.foc.cache

import cloud.filecoin.foc.cache.RetrievalPolicy.*
import kotlinx.coroutines.async
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import java.net.Inet4Address
import java.net.InetAddress
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger

class RawContentReaderTest {
    private val dir = Files.createTempDirectory("foc-raw").toFile()
    private val leaf = FblManifestFixture.case("flat").getValue("leaves").jsonArray.first().jsonObject
    private val payload = FblManifestFixture.hex(leaf.getValue("dataHex").jsonPrimitive.content)
    private val car = FblManifestFixture.hex(leaf.getValue("pieceBytesHex").jsonPrimitive.content)
    private val piece = PieceRef(PieceCidVerifier.computePieceCidV2(car), car.size.toLong(), emptyList())
    private fun ref(bytes: ByteArray) = RawContentRef(
        FblCids.encode(byteArrayOf(1, 0x55, 0x12, 32) + MessageDigest.getInstance("SHA-256").digest(bytes)),
        bytes.size.toLong(), piece,
    )
    private val calls = AtomicInteger()
    private val cache = FocCache.forJvmTest(
        Config(cacheDir = dir, quotaBytes = 1L shl 20, enableProviderLookup = false),
        object : Retriever {
            override suspend fun fetch(ref: PieceRef): ByteArray {
                calls.incrementAndGet()
                return car
            }
        },
    )
    private val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)) as Inet4Address
    private val server = MockWebServer().also { it.start(loopback, 0) }
    private val endpoints = listOf(LanGateway(loopback, server.port, 2000))
    private val raw = ref("synthetic!".toByteArray())
    private fun response(range: String, body: String) = MockResponse().setResponseCode(206)
        .setHeader("Content-Range", "bytes $range").setBody(body)

    @After fun cleanup() {
        cache.close()
        server.shutdown()
        dir.deleteRecursively()
    }

    @Test fun deviceOnlyAndLocalOnlyCannotCallProvider() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(404))
        for (policy in listOf(DeviceOnly, LocalOnly)) {
            cache.openRawContent(raw, policy, endpoints).use { reader ->
                assertTrue(runCatching { reader.readAt(0, 2) }.isFailure)
            }
        }
        assertEquals(1, server.requestCount)
        assertEquals(0, calls.get())
    }

    @Test fun rawSeekAndNetworkChange() = runBlocking {
        server.enqueue(response("2-5/10", "nthe"))
        cache.openRawContent(raw, LocalOnly, endpoints).use { reader ->
            assertArrayEquals("nthe".toByteArray(), reader.readAt(2, 4))
            val request = server.takeRequest()
            assertEquals("/ipfs/${raw.encryptedRootCid}?format=raw", request.path)
            assertEquals("bytes=2-5", request.getHeader("Range"))
            assertNull(request.getHeader("Authorization"))
            cache.onNetworkChanged()
            assertTrue(runCatching { reader.readAt(1, 2) }.isFailure)
            assertTrue(runCatching { reader.readAt(Long.MAX_VALUE, 5) }.isFailure)
        }
        assertEquals(1, server.requestCount)
        assertEquals(0, calls.get())
        assertFalse(cache.exists(piece.pieceCid))
    }

    @Test fun invalidResponsesNeverInstall() = runBlocking {
        server.enqueue(response("1-2/10", "sy"))
        server.enqueue(response("0-1/11", "sy"))
        server.enqueue(response("0-1/10", "s"))
        server.enqueue(response("0-1/10", "syn"))
        server.enqueue(MockResponse().setResponseCode(302).setHeader("Location", "/redirect"))
        server.enqueue(MockResponse().setBody("synthetic?"))
        server.enqueue(MockResponse().setBody("synthetic!"))
        cache.openRawContent(raw, LocalOnly, endpoints).use { reader ->
            repeat(5) { assertTrue(runCatching { reader.readAt(0, 2) }.isFailure) }
            assertTrue(runCatching { reader.readAt(0, 10) }.isFailure)
            assertArrayEquals("synthetic!".toByteArray(), reader.readAt(0, 10))
        }
        assertEquals(7, server.requestCount)
        assertFalse(cache.exists(piece.pieceCid))
    }

    @Test fun localCarAndRemoteBypass() = runBlocking {
        cache.get(piece)
        val content = ref(payload)
        cache.openRawContent(content, LocalFirst, endpoints).use {
            assertArrayEquals(payload, it.readAt(0, payload.size))
        }
        assertEquals(1, calls.get())
        cache.openRawContent(content, RemoteOnly, endpoints).use { reader ->
            val first = async { reader.readAt(0, payload.size) }
            val second = async { reader.readAt(1, payload.size - 1) }
            assertArrayEquals(payload, first.await())
            assertArrayEquals(payload.copyOfRange(1, payload.size), second.await())
        }
        assertEquals(2, calls.get())
        assertEquals(0, server.requestCount)
    }

    @Test fun localFirstEscalatesOnce() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(404))
        cache.openRawContent(ref(payload), LocalFirst, endpoints).use { reader ->
            repeat(2) { assertArrayEquals(payload, reader.readAt(0, payload.size)) }
        }
        assertEquals(1, calls.get())
        assertEquals(1, server.requestCount)
    }

    @Test fun transformedDeviceFileRejected() = runBlocking {
        cache.get(piece, PieceTransform { _, _, output -> output.write(payload) })
        cache.openRawContent(ref(payload), DeviceOnly).use { reader ->
            assertTrue(runCatching { reader.readAt(0, 1) }.isFailure)
        }
        assertEquals(1, calls.get())
    }

    @Test fun networkChangeCancelsPendingLanRead() = runBlocking {
        server.enqueue(MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE))
        val longTimeout = LanGateway(loopback, server.port, 30000)
        cache.openRawContent(raw, LocalOnly, listOf(longTimeout)).use { reader ->
            val read = async(Dispatchers.IO) { runCatching { reader.readAt(2, 4) } }
            assertNotNull(server.takeRequest(3, java.util.concurrent.TimeUnit.SECONDS))
            cache.onNetworkChanged()
            val result = kotlinx.coroutines.withTimeout(3000) { read.await() }
            assertTrue(result.exceptionOrNull() is java.io.IOException)
        }
        assertEquals(0, calls.get())
    }

    @Test fun offlineKuboRawRanges() = runBlocking {
        // Opt in only with a disposable loopback gateway seeded with "synthetic!".
        val port = System.getenv("FOC_TEST_KUBO_PORT")?.toInt()
        org.junit.Assume.assumeNotNull(port)
        val gateway = LanGateway(loopback, checkNotNull(port), 3000)
        cache.openRawContent(raw.copy(carPiece = null), LocalOnly, listOf(gateway)).use { reader ->
            assertArrayEquals("etic!".toByteArray(), reader.readAt(5, 5))
            assertArrayEquals("synt".toByteArray(), reader.readAt(0, 4))
            assertArrayEquals("synthetic!".toByteArray(), reader.readAt(0, 10))
        }
        assertEquals(0, calls.get())
    }

    @Test fun discoversOfflineVaultWithoutGatewayPort() = runBlocking {
        org.junit.Assume.assumeTrue(System.getenv("FOC_TEST_VAULT_DISCOVERY") == "1")
        cache.enableLoopbackDiscovery(loopback, 500)
        cache.openRawContent(raw.copy(carPiece = null), LocalOnly).use { reader ->
            assertArrayEquals("etic!".toByteArray(), reader.readAt(5, 5))
            assertArrayEquals("synt".toByteArray(), reader.readAt(0, 4))
            assertArrayEquals("synthetic!".toByteArray(), reader.readAt(0, 10))
            cache.onNetworkChanged()
            assertTrue(runCatching { reader.readAt(0, 2) }.exceptionOrNull() is java.io.IOException)
        }
        assertEquals(0, calls.get())
    }

    @Test fun networkChangeDoesNotEscalateStaleLocalFirst() = runBlocking {
        server.enqueue(MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE))
        cache.openRawContent(ref(payload), LocalFirst, endpoints).use { reader ->
            val pending = async(Dispatchers.IO) { runCatching { reader.readAt(0, 1) } }
            assertNotNull(server.takeRequest(3, java.util.concurrent.TimeUnit.SECONDS))
            cache.onNetworkChanged()
            assertTrue(kotlinx.coroutines.withTimeout(3000) { pending.await() }.exceptionOrNull() is java.io.IOException)
            assertTrue(runCatching { reader.readAt(0, 1) }.isFailure)
        }
        assertEquals(0, calls.get())
    }

    @Test fun discoveryRejectsWrongIdTruncationAndUnrelatedAddresses() {
        val query = VaultDiscovery.query(2345)
        val reply = query.copyOf().apply { this[2] = 0x84.toByte(); this[7] = 1; this[11] = 3 }
        val service = query.copyOfRange(12, query.size - 4)
        val label = byteArrayOf(1, 97)
        val instance = label + service
        val host = label + byteArrayOf(5) + "local".toByteArray() + byteArrayOf(0)
        fun record(name: ByteArray, type: Int, data: ByteArray) =
            name + byteArrayOf(0, type.toByte(), 0, 1, 0, 0, 0, 8, 0, data.size.toByte()) + data
        val txt = byteArrayOf(3) + "v=1".toByteArray() + byteArrayOf(11) + "path=/ipfs/".toByteArray() +
            byteArrayOf(11) + "range=bytes".toByteArray()
        val packet = reply + record(service, 12, instance) +
            record(instance, 33, byteArrayOf(0, 0, 0, 0, 31, 16) + host) +
            record(instance, 16, txt) + record(host, 1, loopback.address)
        assertEquals(7952 to 8, VaultDiscovery.parse(packet, query, loopback))
        assertNull(VaultDiscovery.parse(packet, VaultDiscovery.query(2346), loopback))
        for (n in packet.indices) assertNull(VaultDiscovery.parse(packet.copyOf(n), query, loopback))
        packet[packet.lastIndex] = 2
        assertNull(VaultDiscovery.parse(packet, query, loopback))
    }
}
