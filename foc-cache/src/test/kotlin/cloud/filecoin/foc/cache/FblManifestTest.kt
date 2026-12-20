package cloud.filecoin.foc.cache

import cloud.filecoin.foc.cache.FblManifestFixture.case
import cloud.filecoin.foc.cache.FblManifestFixture.hex
import cloud.filecoin.foc.cache.FblManifestFixture.toHex
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Manifest resolution against the Python-built fixture: the piece index
 * and the flattened leaf→piece list must match what haven-cli's
 * `leaf_pieces_from_manifest` produced for the same CAR bytes.
 */
class FblManifestTest {

    private fun assertCaseResolves(name: String) {
        val c = case(name)
        val car = CarV1.parse(hex(c.getValue("manifestCarHex").jsonPrimitive.content))
        val expectedLeaves = c.getValue("leaves").jsonArray.map { it.jsonObject }

        val pieces = FblManifest.extractPieceIndex(car.blocks)
        assertEquals(
            expectedLeaves.map { it.getValue("piece").jsonPrimitive.content },
            pieces,
        )

        val leaves = FblManifest.leafPiecesFromManifest(car.root, car.blocks)
        assertEquals(expectedLeaves.size, leaves!!.size)
        for ((expected, actual) in expectedLeaves.zip(leaves)) {
            assertEquals(
                expected.getValue("cidHex").jsonPrimitive.content,
                actual.cid.joinToString("") { "%02x".format(it.toInt() and 0xFF) },
            )
            assertEquals(expected.getValue("piece").jsonPrimitive.content, actual.pieceCid)
            assertEquals(expected.getValue("length").jsonPrimitive.long, actual.length)
        }
    }

    @Test
    fun flatManifestResolves() = assertCaseResolves("flat")

    @Test
    fun nestedManifestResolves() = assertCaseResolves("nested")

    @Test
    fun manifestWithoutIndexIsNotFbl() {
        val fixture = FblManifestFixture.json
        val car = CarV1.parse(
            hex(fixture.getValue("noIndexManifestCarHex").jsonPrimitive.content),
        )
        assertNull(FblManifest.extractPieceIndex(car.blocks))
        assertNull(FblManifest.leafPiecesFromManifest(car.root, car.blocks))
    }

    @Test
    fun indexWithoutRootBlockDoesNotResolve() {
        val car = CarV1.parse(
            hex(case("flat").getValue("manifestCarHex").jsonPrimitive.content),
        )
        val withoutRoot = car.blocks.filterKeys { it != car.root.toHex() }
        // The index is still readable; the tree is not, so resolution fails.
        assertTrue(FblManifest.extractPieceIndex(withoutRoot) != null)
        assertNull(FblManifest.leafPiecesFromManifest(car.root, withoutRoot))
    }

    @Test
    fun cidStringConversionMatchesPython() {
        val c = case("flat")
        val rootHex = c.getValue("rootCidHex").jsonPrimitive.content
        val rootCid = c.getValue("rootCid").jsonPrimitive.content
        val decoded = FblCids.decode(rootCid)
        assertEquals(rootHex, decoded.joinToString("") { "%02x".format(it.toInt() and 0xFF) })
        assertEquals(rootCid, FblCids.encode(decoded))

        assertTrue(FblCids.isFblRootCandidate(rootCid))
        assertTrue(FblCids.isFblRootCandidate(decoded))
        val leafCid = c.getValue("leaves").jsonArray[0].jsonObject
            .getValue("cid").jsonPrimitive.content
        assertTrue(!FblCids.isFblRootCandidate(leafCid)) // raw codec, not dag-cbor

        assertThrows(FblInvalidNodeException::class.java) { FblCids.decode("not-a-cid") }
        assertThrows(FblInvalidNodeException::class.java) { FblCids.encode(byteArrayOf(2, 0x55)) }
    }
}
