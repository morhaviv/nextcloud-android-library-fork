/*
 * Nextcloud Android Library
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: MIT
 */
package com.owncloud.android.lib.common.network

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.util.Base64

class ManualClientCertificateMaterialTest {
    private fun fixture(): ByteArray =
        checkNotNull(javaClass.getResourceAsStream("/certificates/client.p12.base64")).use {
            Base64.getMimeDecoder().decode(it.readBytes())
        }

    @Test
    fun importPreservesPrivateKeyAndCertificateChain() {
        val contents = fixture()
        val password = "for-tests-only".toCharArray()
        val original = KeyStore.getInstance("PKCS12").apply { load(contents.inputStream(), password) }
        val entry =
            original.getEntry(
                original.aliases().nextElement(),
                KeyStore.PasswordProtection(password)
            ) as KeyStore.PrivateKeyEntry
        val normalized = ManualClientCertificateMaterial.normalize(contents, password)
        val identity = ManualClientCertificateMaterial.read(normalized)
        assertArrayEquals(entry.privateKey.encoded, identity.privateKey.encoded)
        assertEquals(entry.certificateChain.toList(), identity.certificateChain().toList())
    }

    @Test
    fun incorrectPasswordIsRejected() {
        assertThrows(IOException::class.java) {
            ManualClientCertificateMaterial.normalize(fixture(), "incorrect".toCharArray())
        }
    }

    @Test
    fun fileWithoutPrivateKeyIsRejected() {
        val empty = KeyStore.getInstance("PKCS12").apply { load(null, CharArray(0)) }
        val contents =
            ByteArrayOutputStream().use {
                empty.store(it, CharArray(0))
                it.toByteArray()
            }
        assertThrows(GeneralSecurityException::class.java) {
            ManualClientCertificateMaterial.normalize(contents, CharArray(0))
        }
    }
}
