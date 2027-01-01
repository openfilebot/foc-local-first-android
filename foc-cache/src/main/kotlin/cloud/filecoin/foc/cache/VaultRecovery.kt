package cloud.filecoin.foc.cache

import java.io.IOException
import java.security.MessageDigest
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/** Canonical raw CARv1 header and the beginning of its single frame. */
internal fun vaultPrefix(cid: ByteArray, length: Long): ByteArray {
    require(cid.size == 36 && length in 1..Long.MAX_VALUE - 36)
    var n = length + cid.size
    val section = java.io.ByteArrayOutputStream()
    while (n >= 128) {
        section.write((n.toInt() and 127) or 128)
        n = n ushr 7
    }
    section.write(n.toInt())
    return byteArrayOf(58, 0xa2.toByte(), 0x65) + "roots".toByteArray() +
        byteArrayOf(0x81.toByte(), 0xd8.toByte(), 42, 0x58, 37, 0) + cid +
        byteArrayOf(0x67) + "version".toByteArray() + 1.toByte() + section.toByteArray() + cid
}

internal suspend fun FocCache.recoverFromVault(
    piece: PieceRef, policy: RetrievalPolicy, network: RawNetwork, store: LocalStore,
): java.io.File? {
    if (policy != RetrievalPolicy.LocalOnly && policy != RetrievalPolicy.LocalFirst) return null
    if (piece.unixFsRoot != null || !piece.pieceCid.startsWith("bafkzcib") ||
        piece.pieceCid.length > 128 || store.hasBlock(piece.pieceCid)) return null
    val parsed = PieceCidVerifier.parsePieceCidV2OrNull(piece.pieceCid) ?: return null
    if (parsed.rawSize > store.quotaBytes || (piece.size != 0L && piece.size != parsed.rawSize)) return null
    val epoch = network.generation
    val browser = network.browser(epoch) ?: return null
    val peers = try { browser.resolve() } catch (_: IOException) {
        network.browser(epoch)
        return null
    }
    for (peer in peers) {
        currentCoroutineContext().ensureActive()
        network.browser(epoch)
        try {
            val hint = browser.lookup(peer.address, piece) ?: continue
            if (hint.logicalSize >= parsed.rawSize) continue
            val cid = FblCids.decode(hint.encryptedRootCid)
            val prefix = vaultPrefix(cid, hint.logicalSize)
            if (parsed.rawSize - prefix.size != hint.logicalSize) continue
            val tmp = store.newTempFile()
            try {
                val sha = MessageDigest.getInstance("SHA-256")
                val tree = PieceTreeHasher()
                tmp.outputStream().buffered().use { out ->
                    out.write(prefix)
                    tree.update(prefix, 0, prefix.size)
                    // Never let an unverified hint choose a public provider or another network.
                    openRawContent(hint, RetrievalPolicy.LocalOnly).use { reader ->
                        var pos = 0L
                        while (pos < hint.logicalSize) {
                            currentCoroutineContext().ensureActive()
                            val count = minOf(1024L * 1024, hint.logicalSize - pos).toInt()
                            val part = network.read(reader, epoch, peer, hint, pos, count)
                            sha.update(part)
                            tree.update(part, 0, part.size)
                            out.write(part)
                            pos += part.size
                        }
                    }
                }
                if (!sha.digest().contentEquals(cid.copyOfRange(4, 36))) continue
                PieceCidVerifier.verifyHasherResult(parsed, tree)
                currentCoroutineContext().ensureActive()
                synchronized(network) {
                    network.browser(epoch)
                    return store.installRecovered(piece.pieceCid, tmp)
                }
            } finally {
                tmp.delete()
            }
        } catch (_: IOException) {
            network.browser(epoch)
        } catch (_: PieceVerificationException) {
            // A wrong mapping on one Vault must not poison another.
        }
    }
    network.browser(epoch)
    return null
}
