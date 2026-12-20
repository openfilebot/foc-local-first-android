package cloud.filecoin.foc.cache

import cloud.filecoin.foc.cache.FblManifestFixture.case
import cloud.filecoin.foc.cache.FblManifestFixture.hex
import cloud.filecoin.foc.cache.FblManifestFixture.toHex
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** CARv1 parsing/unwrapping against the Python-built manifest fixture. */
class CarV1Test {

    @Test
    fun parseManifestCarYieldsRootAndBlocks() {
        val c = case("flat")
        val car = CarV1.parse(hex(c.getValue("manifestCarHex").jsonPrimitive.content))
        assertEquals(
            c.getValue("rootCidHex").jsonPrimitive.content,
            car.root.toHex(),
        )
        // Root node block + piece-index block; leaves are not in the manifest.
        assertEquals(2, car.blocks.size)
        assertTrue(car.block(car.root) != null)
        for (leaf in c.getValue("leaves").jsonArray) {
            val cidHex = leaf.jsonObject.getValue("cidHex").jsonPrimitive.content
            assertTrue("leaf block must not be in manifest", car.blocks[cidHex] == null)
        }
    }

    @Test
    fun unwrapPayloadExtractsSingleBlockRoot() {
        val c = case("flat")
        val manifestCar = hex(c.getValue("manifestCarHex").jsonPrimitive.content)
        val manifestPiece = hex(c.getValue("manifestPieceHex").jsonPrimitive.content)
        assertArrayEquals(manifestCar, CarV1.unwrapPayload(manifestPiece))
        for (leaf in c.getValue("leaves").jsonArray) {
            val o = leaf.jsonObject
            val data = hex(o.getValue("dataHex").jsonPrimitive.content)
            val pieceBytes = hex(o.getValue("pieceBytesHex").jsonPrimitive.content)
            assertArrayEquals(data, CarV1.unwrapPayload(pieceBytes))
        }
    }

    @Test
    fun unwrapPayloadPassesNonCarBytesThrough() {
        val raw = "plain bytes, not a car".toByteArray()
        assertArrayEquals(raw, CarV1.unwrapPayload(raw))
        assertFalse(CarV1.isCarV1(raw))
        assertTrue(
            CarV1.isCarV1(hex(case("flat").getValue("manifestCarHex").jsonPrimitive.content)),
        )
    }

    @Test
    fun unwrapPayloadRejectsDagCborRootedCar() {
        // The manifest CAR itself is rooted at a dag-cbor FBL node, so it
        // cannot be unwrapped as a single raw block.
        val manifestCar = hex(case("flat").getValue("manifestCarHex").jsonPrimitive.content)
        assertThrows(CarException::class.java) { CarV1.unwrapPayload(manifestCar) }
    }

    @Test
    fun parseRejectsNonCarAndTruncatedInput() {
        assertThrows(CarException::class.java) { CarV1.parse("plain bytes".toByteArray()) }
        assertThrows(CarException::class.java) { CarV1.parse(ByteArray(0)) }
        val manifestCar = hex(case("flat").getValue("manifestCarHex").jsonPrimitive.content)
        assertThrows(CarException::class.java) {
            CarV1.parse(manifestCar.copyOf(manifestCar.size - 3))
        }
    }
}
