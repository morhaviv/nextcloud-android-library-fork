/*
 * Nextcloud Android Library
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: MIT
 */
package com.owncloud.android.lib.common.network

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import android.util.Base64
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private const val MAX_PORT = 65535

object ManualClientCertificateStore {
    const val ALIAS_PREFIX = "MANUAL_"
    const val MAX_PKCS12_BYTES = 2 * 1024 * 1024
    private const val KEY_ALIAS = "NextcloudImportedClientCertificatesV1"
    private const val KEY_SIZE_BITS = 256
    private const val GCM_IV_LENGTH = 12
    private const val GCM_TAG_BITS = 128
    private const val FORMAT_VERSION: Byte = 2
    private const val HEADER_LENGTH = 1 + GCM_IV_LENGTH
    private const val BASE64_FLAGS = Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
    private const val KEYSTORE_TYPE = "AndroidKeyStore"
    private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"

    private val lock = Any()
    private val identities = mutableMapOf<String, ManualClientCertificateIdentity>()

    @JvmStatic
    fun aliasFor(
        hostname: String,
        port: Int
    ): String =
        ALIAS_PREFIX + Base64.encodeToString(serverKey(hostname, port).toByteArray(Charsets.UTF_8), BASE64_FLAGS)

    private fun serverFromAlias(alias: String): String {
        require(alias.startsWith(ALIAS_PREFIX))
        val decoded = String(Base64.decode(alias.removePrefix(ALIAS_PREFIX), BASE64_FLAGS), Charsets.UTF_8)
        val separator = decoded.lastIndexOf(':')
        require(separator > 0 && separator < decoded.lastIndex)
        val canonical = serverKey(decoded.substring(0, separator), decoded.substring(separator + 1).toInt())
        require(canonical == decoded)
        return canonical
    }

    private fun file(
        context: Context,
        server: String
    ): File {
        val digest = MessageDigest.getInstance("SHA-256").digest(server.toByteArray(Charsets.UTF_8))
        val name = Base64.encodeToString(digest, BASE64_FLAGS)
        return File(context.noBackupFilesDir, "mtls-$name.enc")
    }

    @JvmStatic
    fun isConfigured(
        context: Context,
        hostname: String,
        port: Int
    ): Boolean =
        synchronized(lock) {
            try {
                AtomicFile(file(context, serverKey(hostname, port))).baseFile.exists()
            } catch (_: GeneralSecurityException) {
                false
            } catch (_: IllegalArgumentException) {
                false
            }
        }

    @JvmStatic
    @Throws(GeneralSecurityException::class, IOException::class)
    fun importCertificate(
        context: Context,
        hostname: String,
        port: Int,
        contents: ByteArray,
        password: CharArray
    ): Unit =
        synchronized(lock) {
            require(contents.isNotEmpty() && contents.size <= MAX_PKCS12_BYTES)
            val server = serverKey(hostname, port)
            val normalized = ManualClientCertificateMaterial.normalize(contents, password)
            try {
                val identity = ManualClientCertificateMaterial.read(normalized)
                val encrypted = encrypt(normalized, server)
                try {
                    AtomicFile(file(context, server)).writeEncrypted(encrypted)
                } finally {
                    encrypted.fill(0)
                }
                identities[server] = identity
            } finally {
                normalized.fill(0)
            }
        }

    @JvmStatic
    @Throws(GeneralSecurityException::class, IOException::class)
    fun remove(
        context: Context,
        hostname: String,
        port: Int
    ): Unit =
        synchronized(lock) {
            val server = serverKey(hostname, port)
            val target = AtomicFile(file(context, server))
            target.delete()
            identities.remove(server)
            if (target.baseFile.exists()) {
                throw IOException("Unable to remove stored client certificate")
            }
        }

    @JvmStatic
    @Throws(GeneralSecurityException::class, IOException::class)
    fun getPrivateKey(
        context: Context,
        alias: String
    ): PrivateKey? = identity(context, serverFromAlias(alias))?.privateKey

    @JvmStatic
    @Throws(GeneralSecurityException::class, IOException::class)
    fun getCertificateChain(
        context: Context,
        alias: String
    ): Array<X509Certificate>? = identity(context, serverFromAlias(alias))?.certificateChain()

    private fun identity(
        context: Context,
        server: String
    ): ManualClientCertificateIdentity? =
        synchronized(lock) {
            val source = AtomicFile(file(context, server))
            if (!source.baseFile.exists()) {
                identities.remove(server)
                return@synchronized null
            }
            identities.getOrPut(server) { readIdentity(source, server) }
        }

    private fun readIdentity(
        source: AtomicFile,
        server: String
    ): ManualClientCertificateIdentity {
        val encrypted = source.readFully()
        val normalized =
            try {
                decrypt(encrypted, server)
            } finally {
                encrypted.fill(0)
            }
        return try {
            ManualClientCertificateMaterial.read(normalized)
        } finally {
            normalized.fill(0)
        }
    }

    internal fun clearCache() = synchronized(lock) { identities.clear() }

    private fun aesKey(): SecretKey {
        val keystore = KeyStore.getInstance(KEYSTORE_TYPE).apply { load(null) }
        val existing = keystore.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) return existing
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_TYPE)
        generator.init(
            KeyGenParameterSpec
                .Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(KEY_SIZE_BITS)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }

    private fun encrypt(
        plaintext: ByteArray,
        server: String
    ): ByteArray {
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, aesKey())
        val iv = cipher.iv
        if (iv.size != GCM_IV_LENGTH) {
            throw GeneralSecurityException("Unexpected AES-GCM IV length")
        }
        // Authenticate the endpoint as well as the key material so blobs cannot be swapped between endpoints.
        cipher.updateAAD(server.toByteArray(Charsets.UTF_8))
        return byteArrayOf(FORMAT_VERSION) + iv + cipher.doFinal(plaintext)
    }

    private fun decrypt(
        encrypted: ByteArray,
        server: String
    ): ByteArray {
        if (encrypted.size < HEADER_LENGTH + GCM_TAG_BITS / Byte.SIZE_BITS || encrypted[0] != FORMAT_VERSION) {
            throw GeneralSecurityException("Invalid encrypted certificate format; re-import the identity")
        }
        val iv = encrypted.copyOfRange(1, HEADER_LENGTH)
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, aesKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(server.toByteArray(Charsets.UTF_8))
        return cipher.doFinal(encrypted, HEADER_LENGTH, encrypted.size - HEADER_LENGTH)
    }
}

private fun serverKey(
    hostname: String,
    port: Int
): String {
    val host = hostname.lowercase(Locale.ROOT)
    require(host.isNotEmpty() && host.none { it.isWhitespace() || it in "/\\@#?" } && port in 1..MAX_PORT) {
        "Invalid TLS hostname or port"
    }
    return "$host:$port"
}

private fun AtomicFile.writeEncrypted(encrypted: ByteArray) {
    val stream = startWrite()
    var finished = false
    try {
        stream.write(encrypted)
        finishWrite(stream)
        finished = true
    } finally {
        if (!finished) {
            failWrite(stream)
        }
    }
}
