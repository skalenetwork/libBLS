/*
Copyright (C) 2018-2019 SKALE Labs

This file is part of libBLS.

libBLS is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published
by the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

libBLS is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with libBLS. If not, see <https://www.gnu.org/licenses/>.

@file libBLS::TEPublicKey.h
@author Sveta Rogova
@date 2019
*/


#define BOOST_TEST_MODULE
#ifdef EMSCRIPTEN
#define BOOST_TEST_DISABLE_ALT_STACK
#endif  // EMSCRIPTEN

#include <boost/test/included/unit_test.hpp>

#include <dkg/dkg.h>
#include <threshold_encryption/TEDecryptSet.h>
#include <threshold_encryption/TEPrivateKey.h>
#include <threshold_encryption/TEPrivateKeyShare.h>
#include <threshold_encryption/TEPublicKey.h>
#include <threshold_encryption/TEPublicKeyShare.h>
#include <threshold_encryption/ThresholdEncryption.h>
#include <threshold_encryption/threshold_encryption.h>
#include <tools/utils.h>

#include <dkg/DKGTEWrapper.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include "legacy_v0_fixtures.h"
#include <test/utils.h>
#include <random>

namespace utf = boost::unit_test;

std::default_random_engine rand_gen( ( unsigned int ) time( 0 ) );

std::string spoilMessage( std::string& message ) {
    std::string mes = message;
    size_t ind = rand_gen() % message.length();
    char ch = rand_gen() % 128;
    while ( mes[ind] == ch )
        ch = rand_gen() % 128;
    mes[ind] = ch;
    return mes;
}

BOOST_TEST_GLOBAL_CONFIGURATION( GlobalConfig );

BOOST_AUTO_TEST_SUITE( ThresholdEncryptionWrappers )

BOOST_AUTO_TEST_CASE( TEMockupEncryption ) {
    std::vector< uint8_t > message;
    size_t msg_length = 64;
    for ( size_t length = 0; length < msg_length; ++length ) {
        message.push_back( rand_gen() % 256 );
    }

    auto encryptedMsg = libBLS::ThresholdEncryption::mockupEncrypt( message );
    auto decryptedMsg = libBLS::ThresholdEncryption::mockupDecrypt( encryptedMsg );

    BOOST_REQUIRE( message == decryptedMsg );
}

BOOST_AUTO_TEST_CASE( TEEncryptDecryptWithAAD ) {
    // Test the full ThresholdEncryption::encrypt/decrypt flow with AAD
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );

    std::vector< uint8_t > message = randomByteVec( 100 );

    // Separate AADs for AES and TE with different values
    std::vector< uint8_t > aadAES = { 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE };
    std::vector< uint8_t > aadTE = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };

    // Encrypt with both AADs
    libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
    metaData.associatedDataAesGcm = aadAES;
    metaData.associatedDataTE = aadTE;
    libBLS::Ciphertext cypher =
        libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, metaData );

    std::vector< libBLS::TEPublicKeyShare > public_key_shares;
    for ( size_t i = 0; i < numAll; i++ ) {
        public_key_shares.emplace_back( libBLS::TEPublicKeyShare( keys.secretKeys[i] ) );
    }

    for ( const auto& cipheredKey : cypher.getKeys() ) {
        // Validate with TE AAD
        libBLS::ThresholdEncryption::validateEncryption( cipheredKey, &aadTE );

        libBLS::TEDecryptSet decrSet( numSigned, numAll );
        for ( size_t i = 0; i < numSigned; i++ ) {
            libBLS::TEDecryptionShare decr_share =
                libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[i] );
            libBLS::ThresholdEncryption::validateDecryptionShare(
                cipheredKey, decr_share, public_key_shares[i], &aadTE );
            decrSet.addValidatedDecryptShare( decr_share );
        }

        libBLS::AES256Key key_decrypted =
            libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decrSet );

        // Decrypt WITH the same AES AAD - should succeed
        std::vector< uint8_t > decipheredMsg =
            libBLS::ThresholdEncryption::decrypt( cypher, key_decrypted, aadAES );
        BOOST_REQUIRE( decipheredMsg == message );
    }
}

BOOST_AUTO_TEST_CASE( TEEncryptDecryptWithWrongAAD ) {
    // Test that decryption fails when AAD doesn't match
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );

    std::vector< uint8_t > message = randomByteVec( 100 );

    // AADs used for encryption
    std::vector< uint8_t > aadAES = { 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE };
    std::vector< uint8_t > aadTE = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    // Wrong AADs for decryption/validation
    std::vector< uint8_t > wrong_aadAES = { 0x11, 0x22, 0x33, 0x44 };
    std::vector< uint8_t > wrong_aadTE = { 0xAA, 0xBB, 0xCC, 0xDD };

    // Encrypt with both AADs
    libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
    metaData.associatedDataAesGcm = aadAES;
    metaData.associatedDataTE = aadTE;
    libBLS::Ciphertext cypher =
        libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, metaData );

    std::vector< libBLS::TEPublicKeyShare > public_key_shares;
    for ( size_t i = 0; i < numAll; i++ ) {
        public_key_shares.emplace_back( libBLS::TEPublicKeyShare( keys.secretKeys[i] ) );
    }

    for ( const auto& cipheredKey : cypher.getKeys() ) {
        // Validate with wrong TE AAD - should fail
        BOOST_REQUIRE_THROW(
            libBLS::ThresholdEncryption::validateEncryption( cipheredKey, &wrong_aadTE ),
            libBLS::ThresholdUtils::IsNotWellFormed );

        // Validate with correct TE AAD - should succeed
        libBLS::ThresholdEncryption::validateEncryption( cipheredKey, &aadTE );

        libBLS::TEDecryptSet decrSet( numSigned, numAll );
        for ( size_t i = 0; i < numSigned; i++ ) {
            libBLS::TEDecryptionShare decr_share =
                libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[i] );
            decrSet.addValidatedDecryptShare( decr_share );
        }

        libBLS::AES256Key key_decrypted =
            libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decrSet );

        // Decrypt with wrong AES AAD - should fail
        BOOST_REQUIRE_THROW(
            libBLS::ThresholdEncryption::decrypt( cypher, key_decrypted, wrong_aadAES ),
            std::runtime_error );

        // Decrypt without AES AAD - should also fail
        BOOST_REQUIRE_THROW(
            libBLS::ThresholdEncryption::decrypt( cypher, key_decrypted, std::nullopt ),
            std::runtime_error );
    }
}

BOOST_AUTO_TEST_CASE( TEValidateDecryptionShareWithWrongAAD ) {
    // Test that validateDecryptionShare fails with wrong TE AAD
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    std::vector< uint8_t > aadTE = { 0x01, 0x02, 0x03, 0x04 };
    std::vector< uint8_t > wrong_aadTE = { 0xAA, 0xBB, 0xCC, 0xDD };

    libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
    metaData.associatedDataTE = aadTE;
    libBLS::Ciphertext cypher =
        libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, metaData );

    std::vector< libBLS::TEPublicKeyShare > public_key_shares;
    for ( size_t i = 0; i < numAll; i++ ) {
        public_key_shares.emplace_back( libBLS::TEPublicKeyShare( keys.secretKeys[i] ) );
    }

    for ( const auto& cipheredKey : cypher.getKeys() ) {
        libBLS::TEDecryptionShare decr_share =
            libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[0] );

        // Validate with correct TE AAD - should succeed
        libBLS::ThresholdEncryption::validateDecryptionShare(
            cipheredKey, decr_share, public_key_shares[0], &aadTE );

        // Validate with wrong TE AAD - should fail
        BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateDecryptionShare(
                                 cipheredKey, decr_share, public_key_shares[0], &wrong_aadTE ),
            libBLS::ThresholdUtils::IsNotWellFormed );

        // Validate with nullptr AAD on AAD-encrypted ciphertext - should fail
        BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateDecryptionShare(
                                 cipheredKey, decr_share, public_key_shares[0], nullptr ),
            libBLS::ThresholdUtils::IsNotWellFormed );
    }
}

BOOST_AUTO_TEST_CASE( TEEncryptWithTEAADOnly ) {
    // Test encryption with only TE AAD (no AES AAD)
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    std::vector< uint8_t > aadTE = { 0x01, 0x02, 0x03, 0x04 };

    libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
    metaData.associatedDataTE = aadTE;  // Only TE AAD, no AES AAD

    libBLS::Ciphertext cypher =
        libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, metaData );

    std::vector< libBLS::TEPublicKeyShare > public_key_shares;
    for ( size_t i = 0; i < numAll; i++ ) {
        public_key_shares.emplace_back( libBLS::TEPublicKeyShare( keys.secretKeys[i] ) );
    }

    for ( const auto& cipheredKey : cypher.getKeys() ) {
        // Validate encryption with TE AAD
        libBLS::ThresholdEncryption::validateEncryption( cipheredKey, &aadTE );

        libBLS::TEDecryptSet decrSet( numSigned, numAll );
        for ( size_t i = 0; i < numSigned; i++ ) {
            libBLS::TEDecryptionShare decr_share =
                libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[i] );
            libBLS::ThresholdEncryption::validateDecryptionShare(
                cipheredKey, decr_share, public_key_shares[i], &aadTE );
            decrSet.addValidatedDecryptShare( decr_share );
        }

        libBLS::AES256Key key_decrypted =
            libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decrSet );

        // Decrypt without AES AAD - should succeed since no AES AAD was used
        std::vector< uint8_t > decipheredMsg =
            libBLS::ThresholdEncryption::decrypt( cypher, key_decrypted, std::nullopt );
        BOOST_REQUIRE( decipheredMsg == message );
    }
}

BOOST_AUTO_TEST_CASE( TEEncryptWithAESAADOnly ) {
    // Test encryption with only AES AAD (no TE AAD)
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    std::vector< uint8_t > aadAES = { 0xDE, 0xAD, 0xBE, 0xEF };

    libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
    metaData.associatedDataAesGcm = aadAES;  // Only AES AAD, no TE AAD

    libBLS::Ciphertext cypher =
        libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, metaData );

    std::vector< libBLS::TEPublicKeyShare > public_key_shares;
    for ( size_t i = 0; i < numAll; i++ ) {
        public_key_shares.emplace_back( libBLS::TEPublicKeyShare( keys.secretKeys[i] ) );
    }

    for ( const auto& cipheredKey : cypher.getKeys() ) {
        // Validate encryption without TE AAD - should succeed
        libBLS::ThresholdEncryption::validateEncryption( cipheredKey, nullptr );

        libBLS::TEDecryptSet decrSet( numSigned, numAll );
        for ( size_t i = 0; i < numSigned; i++ ) {
            libBLS::TEDecryptionShare decr_share =
                libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[i] );
            libBLS::ThresholdEncryption::validateDecryptionShare(
                cipheredKey, decr_share, public_key_shares[i], nullptr );
            decrSet.addValidatedDecryptShare( decr_share );
        }

        libBLS::AES256Key key_decrypted =
            libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decrSet );

        // Decrypt with AES AAD - should succeed
        std::vector< uint8_t > decipheredMsg =
            libBLS::ThresholdEncryption::decrypt( cypher, key_decrypted, aadAES );
        BOOST_REQUIRE( decipheredMsg == message );
    }
}

BOOST_AUTO_TEST_CASE( TEEncryptWithEmptyAAD ) {
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    // Empty AAD vectors
    std::vector< uint8_t > emptyAadAES = {};
    std::vector< uint8_t > emptyAadTE = {};

    libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
    metaData.associatedDataAesGcm = emptyAadAES;
    metaData.associatedDataTE = emptyAadTE;

    libBLS::Ciphertext cypher =
        libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, metaData );

    std::vector< libBLS::TEPublicKeyShare > public_key_shares;
    for ( size_t i = 0; i < numAll; i++ ) {
        public_key_shares.emplace_back( libBLS::TEPublicKeyShare( keys.secretKeys[i] ) );
    }

    for ( const auto& cipheredKey : cypher.getKeys() ) {
        // Validate with empty TE AAD
        libBLS::ThresholdEncryption::validateEncryption( cipheredKey, &emptyAadTE );

        libBLS::TEDecryptSet decrSet( numSigned, numAll );
        for ( size_t i = 0; i < numSigned; i++ ) {
            libBLS::TEDecryptionShare decr_share =
                libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[i] );
            decrSet.addValidatedDecryptShare( decr_share );
        }

        libBLS::AES256Key key_decrypted =
            libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decrSet );

        // Decrypt with empty AES AAD
        std::vector< uint8_t > decipheredMsg =
            libBLS::ThresholdEncryption::decrypt( cypher, key_decrypted, emptyAadAES );
        BOOST_REQUIRE( decipheredMsg == message );
    }
}

BOOST_AUTO_TEST_CASE( TEValidateWithoutAADOnAADEncrypted ) {
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    std::vector< uint8_t > aadTE = { 0x01, 0x02, 0x03, 0x04 };

    libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
    metaData.associatedDataTE = aadTE;

    libBLS::Ciphertext cypher =
        libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, metaData );

    for ( const auto& cipheredKey : cypher.getKeys() ) {
        // Validate without TE AAD (nullptr) - should fail
        BOOST_REQUIRE_THROW(
            libBLS::ThresholdEncryption::validateEncryption( cipheredKey, nullptr ),
            libBLS::ThresholdUtils::IsNotWellFormed );

        // Validate with correct TE AAD - should succeed
        libBLS::ThresholdEncryption::validateEncryption( cipheredKey, &aadTE );
    }
}

BOOST_AUTO_TEST_CASE( TEBatchValidationWithAAD ) {
    // Test batch validation with AAD
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    // Create multiple ciphertexts with AAD
    size_t batchSize = 5;
    std::vector< libBLS::CipheredKey > cipheredKeys;
    std::vector< std::vector< uint8_t > > aadVec;

    for ( size_t i = 0; i < batchSize; ++i ) {
        std::vector< uint8_t > aadTE = { 0x01, 0x02, 0x03, static_cast< uint8_t >( i ) };
        aadVec.push_back( aadTE );

        libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
        metaData.associatedDataTE = aadTE;

        libBLS::Ciphertext cypher =
            libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, metaData );
        cipheredKeys.push_back( cypher.getKeys()[0] );
    }

    // Batch validate with correct AADs - all should pass
    auto results = libBLS::ThresholdEncryption::validateEncryptionBatch( cipheredKeys, &aadVec );
    BOOST_REQUIRE( results.size() == batchSize );
    for ( size_t i = 0; i < batchSize; ++i ) {
        BOOST_REQUIRE( results[i] == true );
    }

    // Create wrong AADs
    std::vector< std::vector< uint8_t > > wrongAadVec;
    for ( size_t i = 0; i < batchSize; ++i ) {
        wrongAadVec.push_back( { 0xFF, 0xFE, 0xFD, static_cast< uint8_t >( i ) } );
    }

    // Batch validate with wrong AADs - all should fail
    auto wrongResults =
        libBLS::ThresholdEncryption::validateEncryptionBatch( cipheredKeys, &wrongAadVec );
    BOOST_REQUIRE( wrongResults.size() == batchSize );
    for ( size_t i = 0; i < batchSize; ++i ) {
        BOOST_REQUIRE( wrongResults[i] == false );
    }
}

BOOST_AUTO_TEST_CASE( TEBatchValidationWithPartialAAD ) {
    // Test batch validation with partial AAD (fewer AADs than ciphertexts)
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    // Create 5 ciphertexts: first 3 with AAD, last 2 without AAD
    size_t batchSize = 5;
    size_t aadCount = 3;
    std::vector< libBLS::CipheredKey > cipheredKeys;
    std::vector< std::vector< uint8_t > > aadVec;

    // First 3 ciphertexts encrypted WITH AAD
    for ( size_t i = 0; i < aadCount; ++i ) {
        std::vector< uint8_t > aadTE = { 0x01, 0x02, 0x03, static_cast< uint8_t >( i ) };
        aadVec.push_back( aadTE );

        libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
        metaData.associatedDataTE = aadTE;

        libBLS::Ciphertext cypher =
            libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, metaData );
        cipheredKeys.push_back( cypher.getKeys()[0] );
    }

    // Last 2 ciphertexts encrypted WITHOUT AAD
    for ( size_t i = aadCount; i < batchSize; ++i ) {
        libBLS::Ciphertext cypher =
            libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic );
        cipheredKeys.push_back( cypher.getKeys()[0] );
    }

    // Batch validate with partial AAD (3 AADs for 5 ciphertexts)
    // First 3 should validate with their AAD, last 2 should validate without AAD
    auto results = libBLS::ThresholdEncryption::validateEncryptionBatch( cipheredKeys, &aadVec );
    BOOST_REQUIRE( results.size() == batchSize );
    for ( size_t i = 0; i < batchSize; ++i ) {
        BOOST_REQUIRE( results[i] == true );
    }

    // Test parallel version
    auto resultsParallel =
        libBLS::ThresholdEncryption::validateEncryptionBatchParallel( cipheredKeys, &aadVec );
    BOOST_REQUIRE( resultsParallel.size() == batchSize );
    for ( size_t i = 0; i < batchSize; ++i ) {
        BOOST_REQUIRE( resultsParallel[i] == true );
    }

    // Verify that wrong AAD on first 3 fails, while last 2 still pass (no AAD)
    std::vector< std::vector< uint8_t > > wrongAadVec;
    for ( size_t i = 0; i < aadCount; ++i ) {
        wrongAadVec.push_back( { 0xFF, 0xFE, 0xFD, static_cast< uint8_t >( i ) } );
    }

    auto wrongResults =
        libBLS::ThresholdEncryption::validateEncryptionBatch( cipheredKeys, &wrongAadVec );
    BOOST_REQUIRE( wrongResults.size() == batchSize );
    // First 3 should fail (wrong AAD)
    for ( size_t i = 0; i < aadCount; ++i ) {
        BOOST_REQUIRE( wrongResults[i] == false );
    }
    // Last 2 should pass (no AAD required)
    for ( size_t i = aadCount; i < batchSize; ++i ) {
        BOOST_REQUIRE( wrongResults[i] == true );
    }
}

BOOST_AUTO_TEST_CASE( TEBatchValidationWithEmptyAADEntries ) {
    // Test batch validation where some AAD entries are empty vectors
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    size_t batchSize = 4;
    std::vector< libBLS::CipheredKey > cipheredKeys;
    std::vector< std::vector< uint8_t > > aadVec;

    // Create ciphertexts: 0->with AAD, 1->without AAD, 2->with AAD, 3->without AAD
    for ( size_t i = 0; i < batchSize; ++i ) {
        if ( i % 2 == 0 ) {
            // Even indices: encrypt WITH AAD
            std::vector< uint8_t > aadTE = { 0xAA, 0xBB, static_cast< uint8_t >( i ) };
            aadVec.push_back( aadTE );

            libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
            metaData.associatedDataTE = aadTE;

            libBLS::Ciphertext cypher =
                libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, metaData );
            cipheredKeys.push_back( cypher.getKeys()[0] );
        } else {
            // Odd indices: encrypt WITHOUT AAD and push empty AAD vector
            aadVec.push_back( {} );  // empty AAD

            libBLS::Ciphertext cypher =
                libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic );
            cipheredKeys.push_back( cypher.getKeys()[0] );
        }
    }

    // Batch validate - empty AAD should be treated as no AAD
    auto results = libBLS::ThresholdEncryption::validateEncryptionBatch( cipheredKeys, &aadVec );
    BOOST_REQUIRE( results.size() == batchSize );
    for ( size_t i = 0; i < batchSize; ++i ) {
        BOOST_REQUIRE( results[i] == true );
    }

    // Test parallel version
    auto resultsParallel =
        libBLS::ThresholdEncryption::validateEncryptionBatchParallel( cipheredKeys, &aadVec );
    BOOST_REQUIRE( resultsParallel.size() == batchSize );
    for ( size_t i = 0; i < batchSize; ++i ) {
        BOOST_REQUIRE( resultsParallel[i] == true );
    }
}

BOOST_AUTO_TEST_CASE( TEBatchValidationRejectsExcessiveAAD ) {
    // Test that batch validation throws when AAD vector is larger than ciphertext vector
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    size_t batchSize = 3;
    std::vector< libBLS::CipheredKey > cipheredKeys;
    std::vector< std::vector< uint8_t > > aadVec;

    // Create 3 ciphertexts
    for ( size_t i = 0; i < batchSize; ++i ) {
        libBLS::Ciphertext cypher =
            libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic );
        cipheredKeys.push_back( cypher.getKeys()[0] );
    }

    // Create 5 AAD entries (more than ciphertexts)
    for ( size_t i = 0; i < 5; ++i ) {
        aadVec.push_back( { 0x01, 0x02, static_cast< uint8_t >( i ) } );
    }

    // Should throw: AAD size cannot exceed ciphertext size
    BOOST_REQUIRE_THROW(
        libBLS::ThresholdEncryption::validateEncryptionBatch( cipheredKeys, &aadVec ),
        libBLS::ThresholdUtils::IncorrectInput );

    BOOST_REQUIRE_THROW(
        libBLS::ThresholdEncryption::validateEncryptionBatchParallel( cipheredKeys, &aadVec ),
        libBLS::ThresholdUtils::IncorrectInput );
}

BOOST_AUTO_TEST_CASE( TEDecryptionSharesBatchValidationWithPartialAAD ) {
    // Test batch validation of decryption shares with partial AAD
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    // Create 4 ciphertexts: first 2 with AAD, last 2 without
    size_t batchSize = 4;
    size_t aadCount = 2;
    std::vector< libBLS::CipheredKey > cipheredKeys;
    std::vector< std::vector< uint8_t > > aadVec;

    // First 2 with AAD
    for ( size_t i = 0; i < aadCount; ++i ) {
        std::vector< uint8_t > aadTE = { 0x10, 0x20, static_cast< uint8_t >( i ) };
        aadVec.push_back( aadTE );

        libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
        metaData.associatedDataTE = aadTE;

        libBLS::Ciphertext cypher =
            libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, metaData );
        cipheredKeys.push_back( cypher.getKeys()[0] );
    }

    // Last 2 without AAD
    for ( size_t i = aadCount; i < batchSize; ++i ) {
        libBLS::Ciphertext cypher =
            libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic );
        cipheredKeys.push_back( cypher.getKeys()[0] );
    }

    // Generate decryption shares for all ciphertexts from all signers
    std::vector< libBLS::TEDecryptionShare > shares;
    std::vector< libBLS::TEPublicKeyShare > pubKeys;

    for ( size_t i = 0; i < batchSize; ++i ) {
        for ( size_t j = 0; j < numAll; ++j ) {
            shares.push_back( libBLS::ThresholdEncryption::partialDecrypt(
                cipheredKeys[i], keys.secretKeys[j] ) );
            pubKeys.push_back( keys.publicKeys[j] );
        }
    }

    // Validate with partial AAD (2 AADs for 4 ciphertexts)
    auto results = libBLS::ThresholdEncryption::validateDecryptionSharesBatch(
        cipheredKeys, shares, pubKeys, &aadVec );
    BOOST_REQUIRE( results.size() == batchSize * numAll );
    for ( size_t i = 0; i < results.size(); ++i ) {
        BOOST_REQUIRE( results[i] == true );
    }

    // Test parallel version
    auto resultsParallel = libBLS::ThresholdEncryption::validateDecryptionSharesBatchParallel(
        cipheredKeys, shares, pubKeys, &aadVec );
    BOOST_REQUIRE( resultsParallel.size() == batchSize * numAll );
    for ( size_t i = 0; i < resultsParallel.size(); ++i ) {
        BOOST_REQUIRE( resultsParallel[i] == true );
    }

    // Test with wrong AAD on first 2 - should fail, last 2 should still pass
    std::vector< std::vector< uint8_t > > wrongAadVec = { { 0xFF, 0xFF, 0x00 },
        { 0xFF, 0xFF, 0x01 } };

    auto wrongResults = libBLS::ThresholdEncryption::validateDecryptionSharesBatch(
        cipheredKeys, shares, pubKeys, &wrongAadVec );

    for ( size_t i = 0; i < batchSize; ++i ) {
        for ( size_t j = 0; j < numAll; ++j ) {
            size_t idx = i * numAll + j;
            if ( i < aadCount ) {
                // First 2 ciphertexts: wrong AAD, should fail
                BOOST_REQUIRE( wrongResults[idx] == false );
            } else {
                // Last 2 ciphertexts: no AAD, should pass
                BOOST_REQUIRE( wrongResults[idx] == true );
            }
        }
    }
}

BOOST_AUTO_TEST_CASE( TEDecryptionSharesBatchRejectsExcessiveAAD ) {
    // Test that decryption share batch validation throws when AAD vector exceeds ciphertext count
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    // Create 2 ciphertexts
    std::vector< libBLS::CipheredKey > cipheredKeys;
    for ( size_t i = 0; i < 2; ++i ) {
        libBLS::Ciphertext cypher =
            libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic );
        cipheredKeys.push_back( cypher.getKeys()[0] );
    }

    // Generate decryption shares
    std::vector< libBLS::TEDecryptionShare > shares;
    std::vector< libBLS::TEPublicKeyShare > pubKeys;
    for ( size_t i = 0; i < 2; ++i ) {
        for ( size_t j = 0; j < numAll; ++j ) {
            shares.push_back( libBLS::ThresholdEncryption::partialDecrypt(
                cipheredKeys[i], keys.secretKeys[j] ) );
            pubKeys.push_back( keys.publicKeys[j] );
        }
    }

    // Create 4 AAD entries (more than 2 ciphertexts)
    std::vector< std::vector< uint8_t > > aadVec;
    for ( size_t i = 0; i < 4; ++i ) {
        aadVec.push_back( { 0x01, static_cast< uint8_t >( i ) } );
    }

    // Should throw: AAD size cannot exceed ciphertext count
    BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateDecryptionSharesBatch(
                             cipheredKeys, shares, pubKeys, &aadVec ),
        libBLS::ThresholdUtils::IncorrectInput );

    BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateDecryptionSharesBatchParallel(
                             cipheredKeys, shares, pubKeys, &aadVec ),
        libBLS::ThresholdUtils::IncorrectInput );
}


BOOST_AUTO_TEST_CASE( TEEncryptDeterministicSeededKeyAndScalar ) {
    const size_t numAll = 4;
    const size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    libBLS::Seed256 seedA{};
    libBLS::Seed256 seedB{};
    seedA.data.fill( 0x42 );
    seedB.data.fill( 0x43 );

    std::vector< libBLS::algebra::G2Point > rawPublicKeys = { keys.commonPublic.getPublicKeyRaw() };

    libBLS::EncryptMetaData metaDataA( libBLS::EncryptionVersion::V1 );

    libBLS::CipherResult cipher1 = libBLS::TE::encryptWithAESDeterministic(
        message, rawPublicKeys, seedA, metaDataA );
    libBLS::CipherResult cipher2 = libBLS::TE::encryptWithAESDeterministic(
        message, rawPublicKeys, seedA, metaDataA );

    BOOST_REQUIRE( cipher1.ciphertext );
    BOOST_REQUIRE( cipher2.ciphertext );
    BOOST_CHECK( cipher1.randomSecret == cipher2.randomSecret );
    BOOST_CHECK( cipher1.ciphertext->getKeys() == cipher2.ciphertext->getKeys() );
    BOOST_CHECK( cipher1.ciphertext->toBytes() == cipher2.ciphertext->toBytes() );

    libBLS::EncryptMetaData metaDataB( libBLS::EncryptionVersion::V1 );
    libBLS::CipherResult cipher3 = libBLS::TE::encryptWithAESDeterministic(
        message, rawPublicKeys, seedB, metaDataB );

    BOOST_REQUIRE( cipher3.ciphertext );
    BOOST_CHECK( cipher1.randomSecret != cipher3.randomSecret );
    BOOST_CHECK( cipher1.ciphertext->getKeys() != cipher3.ciphertext->getKeys() );
    BOOST_CHECK( cipher1.ciphertext->toBytes() != cipher3.ciphertext->toBytes() );

    libBLS::CipherResult cipher4 = libBLS::TE::encryptWithAES( message, rawPublicKeys );

    BOOST_REQUIRE( cipher4.ciphertext );
    BOOST_CHECK( cipher1.ciphertext->getKeys() != cipher4.ciphertext->getKeys() );
    BOOST_CHECK( cipher1.ciphertext->toBytes() != cipher4.ciphertext->toBytes() );

    std::vector< libBLS::TEPublicKeyShare > publicKeyShares;
    publicKeyShares.reserve( numSigned );
    for ( size_t i = 0; i < numSigned; ++i ) {
        publicKeyShares.emplace_back( libBLS::TEPublicKeyShare( keys.secretKeys[i] ) );
    }

    const libBLS::CipheredKey& cipheredKey1 = cipher1.ciphertext->getKeys().at( 0 );
    libBLS::ThresholdEncryption::validateEncryption( cipheredKey1, nullptr );

    libBLS::TEDecryptSet decryptSet1( numSigned, numAll );
    for ( size_t i = 0; i < numSigned; ++i ) {
        libBLS::TEDecryptionShare decrShare =
            libBLS::ThresholdEncryption::partialDecrypt( cipheredKey1, keys.secretKeys[i] );
        libBLS::ThresholdEncryption::validateDecryptionShare(
            cipheredKey1, decrShare, publicKeyShares[i], nullptr );
        decryptSet1.addValidatedDecryptShare( decrShare );
    }

    libBLS::AES256Key keyDecrypted1 =
        libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey1, decryptSet1 );
    std::vector< uint8_t > decryptedMsg1 =
        libBLS::ThresholdEncryption::decrypt( *cipher1.ciphertext, keyDecrypted1, std::nullopt );
    BOOST_REQUIRE( decryptedMsg1 == message );
}

// Cross-node determinism - two independent "nodes" with same seed produce identical output
BOOST_AUTO_TEST_CASE( TESeededCrossNodeDeterminism ) {
    const size_t numAll = 4;
    const size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    // Fixed seed that both "nodes" will use
    libBLS::Seed256 sharedSeed{};
    sharedSeed.data.fill( 0xAB );

    std::vector< libBLS::algebra::G2Point > rawPublicKeys = { keys.commonPublic.getPublicKeyRaw() };

    // Simulate Node A encryption
    libBLS::EncryptMetaData metaDataNodeA( libBLS::EncryptionVersion::V1 );
    libBLS::CipherResult cipherNodeA = libBLS::TE::encryptWithAESDeterministic(
        message, rawPublicKeys, sharedSeed, metaDataNodeA );

    // Simulate Node B encryption (independent, same seed)
    libBLS::EncryptMetaData metaDataNodeB( libBLS::EncryptionVersion::V1 );
    libBLS::CipherResult cipherNodeB = libBLS::TE::encryptWithAESDeterministic(
        message, rawPublicKeys, sharedSeed, metaDataNodeB );

    // Both nodes must produce identical ciphertexts
    BOOST_REQUIRE( cipherNodeA.ciphertext );
    BOOST_REQUIRE( cipherNodeB.ciphertext );
    BOOST_CHECK( cipherNodeA.randomSecret == cipherNodeB.randomSecret );
    BOOST_CHECK( cipherNodeA.ciphertext->toBytes() == cipherNodeB.ciphertext->toBytes() );
    BOOST_CHECK( cipherNodeA.ciphertext->getKeys() == cipherNodeB.ciphertext->getKeys() );
    BOOST_CHECK( cipherNodeA.ciphertext->getData() == cipherNodeB.ciphertext->getData() );
}

// Multiple message sequence - same seed encrypting multiple messages in order
BOOST_AUTO_TEST_CASE( TESeededMultipleMessageSequence ) {
    const size_t numAll = 4;
    const size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );

    std::vector< uint8_t > msg1 = randomByteVec( 50 );
    std::vector< uint8_t > msg2 = randomByteVec( 75 );
    std::vector< uint8_t > msg3 = randomByteVec( 100 );

    libBLS::Seed256 seed{};
    seed.data.fill( 0xCD );

    std::vector< libBLS::algebra::G2Point > rawPublicKeys = { keys.commonPublic.getPublicKeyRaw() };

    // Node A encrypts 3 messages in sequence
    libBLS::EncryptMetaData metaA1( libBLS::EncryptionVersion::V1 ),
        metaA2( libBLS::EncryptionVersion::V1 ), metaA3( libBLS::EncryptionVersion::V1 );
    auto cipherA1 = libBLS::TE::encryptWithAESDeterministic(
        msg1, rawPublicKeys, seed, metaA1 );
    auto cipherA2 = libBLS::TE::encryptWithAESDeterministic(
        msg2, rawPublicKeys, seed, metaA2 );
    auto cipherA3 = libBLS::TE::encryptWithAESDeterministic(
        msg3, rawPublicKeys, seed, metaA3 );

    // Node B encrypts same 3 messages in same sequence
    libBLS::EncryptMetaData metaB1( libBLS::EncryptionVersion::V1 ),
        metaB2( libBLS::EncryptionVersion::V1 ), metaB3( libBLS::EncryptionVersion::V1 );
    auto cipherB1 = libBLS::TE::encryptWithAESDeterministic(
        msg1, rawPublicKeys, seed, metaB1 );
    auto cipherB2 = libBLS::TE::encryptWithAESDeterministic(
        msg2, rawPublicKeys, seed, metaB2 );
    auto cipherB3 = libBLS::TE::encryptWithAESDeterministic(
        msg3, rawPublicKeys, seed, metaB3 );

    // All corresponding ciphertexts must match between nodes
    BOOST_CHECK( cipherA1.ciphertext->toBytes() == cipherB1.ciphertext->toBytes() );
    BOOST_CHECK( cipherA2.ciphertext->toBytes() == cipherB2.ciphertext->toBytes() );
    BOOST_CHECK( cipherA3.ciphertext->toBytes() == cipherB3.ciphertext->toBytes() );

    // Each ciphertext must be different (different messages)
    BOOST_CHECK( cipherA1.ciphertext->toBytes() != cipherA2.ciphertext->toBytes() );
    BOOST_CHECK( cipherA2.ciphertext->toBytes() != cipherA3.ciphertext->toBytes() );

    // Random secrets are derived from seed, so with same seed they're the SAME
    BOOST_CHECK( cipherA1.randomSecret == cipherA2.randomSecret );
    BOOST_CHECK( cipherA2.randomSecret == cipherA3.randomSecret );
    BOOST_CHECK( cipherA1.randomSecret == cipherB1.randomSecret );
}

// Seeded ciphertext can be decrypted correctly by any node
BOOST_AUTO_TEST_CASE( TESeededEncryptionDecryptionFlow ) {
    const size_t numAll = 4;
    const size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 100 );

    libBLS::Seed256 seed{};
    seed.data.fill( 0xEF );

    // Encrypt with seed using high-level wrapper
    libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
    libBLS::Ciphertext ciphertext = libBLS::ThresholdEncryption::encryptDeterministic(
        message, keys.commonPublic, seed, metaData );

    // Prepare public key shares for validation
    std::vector< libBLS::TEPublicKeyShare > publicKeyShares;
    for ( size_t i = 0; i < numSigned; ++i ) {
        publicKeyShares.emplace_back( libBLS::TEPublicKeyShare( keys.secretKeys[i] ) );
    }

    for ( const auto& cipheredKey : ciphertext.getKeys() ) {
        // Validate the seeded encryption
        libBLS::ThresholdEncryption::validateEncryption( cipheredKey, nullptr );

        // Partial decrypt with each signer
        libBLS::TEDecryptSet decryptSet( numSigned, numAll );
        for ( size_t i = 0; i < numSigned; ++i ) {
            libBLS::TEDecryptionShare decrShare =
                libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[i] );
            libBLS::ThresholdEncryption::validateDecryptionShare(
                cipheredKey, decrShare, publicKeyShares[i], nullptr );
            decryptSet.addValidatedDecryptShare( decrShare );
        }

        // Combine shares and decrypt
        libBLS::AES256Key aesKey =
            libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decryptSet );

        // Validate combined decryption
        libBLS::ThresholdEncryption::validateCombinedDecryption(
            ciphertext, aesKey, keys.commonPublic );

        // Decrypt and verify message
        std::vector< uint8_t > decryptedMessage =
            libBLS::ThresholdEncryption::decrypt( ciphertext, aesKey, std::nullopt );
        BOOST_REQUIRE( decryptedMessage == message );
    }
}

BOOST_AUTO_TEST_CASE( TEProcessWithWrappers ) {
    for ( size_t i = 0; i < 10; i++ ) {
        size_t numAll = rand_gen() % 16 + 1;
        size_t numSigned = rand_gen() % numAll + 1;

        libBLS::Dkg dkg_te( numSigned, numAll );

        std::vector< libBLS::algebra::FrScalar > poly = dkg_te.GeneratePolynomial();

        libBLS::algebra::FrScalar zero_el = libBLS::algebra::FrScalar::zero();

        libBLS::algebra::FrScalar common_skey = dkg_te.PolynomialValue( poly, zero_el );
        BOOST_REQUIRE( common_skey == poly.at( 0 ) );

        libBLS::TEPrivateKey common_private( common_skey );

        std::vector< uint8_t > message;
        size_t msg_length = 64;
        for ( size_t length = 0; length < msg_length; ++length ) {
            message.push_back( rand_gen() % 256 );
        }

        libBLS::TEPublicKey common_public( common_private );
        libBLS::Ciphertext cypher = libBLS::ThresholdEncryption::encrypt( message, common_public );

        std::vector< libBLS::algebra::FrScalar > skeys = dkg_te.SecretKeyContribution( poly );
        std::vector< libBLS::TEPrivateKeyShare > skey_shares;
        std::vector< libBLS::TEPublicKeyShare > public_key_shares;
        for ( size_t i = 0; i < numAll; i++ ) {
            skey_shares.emplace_back(
                libBLS::TEPrivateKeyShare( skeys[i], i + 1, numSigned, numAll ) );
            public_key_shares.emplace_back( libBLS::TEPublicKeyShare( skey_shares[i] ) );
        }

        for ( size_t i = 0; i < numAll - numSigned; ++i ) {
            size_t ind4del = rand_gen() % skey_shares.size();
            auto pos4del = skey_shares.begin();
            advance( pos4del, ind4del );
            skey_shares.erase( pos4del );
            auto pos2 = public_key_shares.begin();
            advance( pos2, ind4del );
            public_key_shares.erase( pos2 );
        }

        for ( const auto& cipheredKey : cypher.getKeys() ) {
            libBLS::TEDecryptSet decrSet( numSigned, numAll );
            for ( size_t i = 0; i < numSigned; i++ ) {
                libBLS::TEDecryptionShare share =
                    libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, skey_shares[i] );
                libBLS::ThresholdEncryption::validateDecryptionShare(
                    cipheredKey, share, public_key_shares[i] );
                decrSet.addValidatedDecryptShare( share );
            }
            // each can only combine the shares once - thus several copies
            libBLS::TEDecryptSet decr_set2 = decrSet;
            libBLS::TEDecryptSet decr_set3 = decrSet;
            libBLS::TEDecryptSet decr_set4 = decrSet;


            // 1) Merge the set normally
            libBLS::AES256Key key =
                libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decrSet );

            libBLS::ThresholdEncryption::validateCombinedDecryption( cypher, key, common_public );

            std::vector< uint8_t > decipheredMsg =
                libBLS::ThresholdEncryption::decrypt( cypher, key );
            BOOST_REQUIRE( decipheredMsg == message );

            // 2) cannot add after merge
            BOOST_REQUIRE_THROW( decrSet.addValidatedDecryptShare( libBLS::TEDecryptionShare(
                                     libBLS::algebra::G2Point::random(), 1 ) ),
                libBLS::ThresholdUtils::IncorrectInput );

            // 3) Merge set with corrupted data - will fail at decryption step.
            // Ciphertext should always be validated before any other TE call. This
            // test is to check last-resort safety check.
            libBLS::CipheredKey bad_cyphered_key = cipheredKey;  // corrupt V in cypher

            size_t ind4del = rand_gen() % libBLS::AES_256_KEY_SIZE_BYTES;
            bad_cyphered_key.V[ind4del] = rand_gen() % 256;
            bad_cyphered_key.V[( ind4del + 1 ) % libBLS::AES_256_KEY_SIZE_BYTES] = rand_gen() % 256;

            // corrupting V field changes the key - and decryption throws
            libBLS::AES256Key corruptedKey =
                libBLS::ThresholdEncryption::combineValidatedShares( bad_cyphered_key, decr_set2 );
            BOOST_REQUIRE( key != corruptedKey );
            BOOST_REQUIRE_THROW(
                libBLS::ThresholdEncryption::decrypt( cypher, corruptedKey ), std::runtime_error );

            bad_cyphered_key = cipheredKey;  // corrupt U in cypher
            libBLS::algebra::G2Point rand_el = libBLS::algebra::G2Point::random();
            bad_cyphered_key.U = rand_el;

            // changing U only results in failure at decryption validation step
            libBLS::Ciphertext cipherWithBadKey = cypher;
            cipherWithBadKey.keys[0] = bad_cyphered_key;
            // the deciphered key will still be correct, but the final decryption will not
            corruptedKey =
                libBLS::ThresholdEncryption::combineValidatedShares( bad_cyphered_key, decr_set3 );
            decipheredMsg = libBLS::ThresholdEncryption::decrypt( cypher, corruptedKey );

            try {
                libBLS::ThresholdEncryption::validateDecipheredMessage(
                    decipheredMsg, cipherWithBadKey, corruptedKey, common_public );
                BOOST_FAIL( "Expected exception, but none thrown" );
            } catch ( const libBLS::ThresholdUtils::IsNotWellFormed& ) {
                // In case final reconstructed key does not match the one in ciphertext
            } catch ( const libBLS::ThresholdUtils::IncorrectInput& ) {
                // In case deciphered text has tampered invalid rand secret that does not build into
                // FrScalar
            } catch ( ... ) {
                BOOST_FAIL( "Unexpected exception type thrown" );
            }

            // changing U only results in failure at decryption validation step.
            bad_cyphered_key = cipheredKey;  // corrupt W in cypher
            libBLS::algebra::G1Point rand_el2 = libBLS::algebra::G1Point::random();
            bad_cyphered_key.W = rand_el2;
            // the deciphered key will still be correct, but the final decryption will not
            corruptedKey =
                libBLS::ThresholdEncryption::combineValidatedShares( bad_cyphered_key, decr_set4 );
            decipheredMsg = libBLS::ThresholdEncryption::decrypt( cypher, corruptedKey );

            try {
                libBLS::ThresholdEncryption::validateDecipheredMessage(
                    decipheredMsg, cipherWithBadKey, corruptedKey, common_public );
                BOOST_FAIL( "Expected exception, but none thrown" );
            } catch ( const libBLS::ThresholdUtils::IsNotWellFormed& ) {
                // In case final reconstructed key does not match the one in ciphertext
            } catch ( const libBLS::ThresholdUtils::IncorrectInput& ) {
                // In case deciphered text has tampered invalid rand secret that does not build into
                // FrScalar
            } catch ( ... ) {
                BOOST_FAIL( "Unexpected exception type thrown" );
            }


            size_t ind = rand_gen() % numSigned;  // corrupt random private key share

            libBLS::algebra::FrScalar bad_pkey = libBLS::algebra::FrScalar::random();
            libBLS::TEPrivateKeyShare bad_key(
                bad_pkey, skey_shares[ind].getSignerIndex(), numSigned, numAll );
            skey_shares[ind] = bad_key;


            libBLS::TEDecryptSet bad_decr_set( numSigned, numAll );
            for ( size_t i = 0; i < numSigned; i++ ) {
                libBLS::TEDecryptionShare decr_share =
                    libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, skey_shares[i] );
                if ( i == ind )
                    BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateDecryptionShare(
                                             cipheredKey, decr_share, public_key_shares[i] ),
                        libBLS::ThresholdUtils::IsNotWellFormed );
                bad_decr_set.addValidatedDecryptShare( decr_share );
            }

            libBLS::AES256Key bad_key_decrypted =
                libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, bad_decr_set );
            BOOST_REQUIRE( key != bad_key_decrypted );
        }
    }
}

BOOST_AUTO_TEST_CASE( ShortTEProcessWithWrappers ) {
    for ( size_t i = 0; i < 10; ++i ) {
        size_t numAll = rand_gen() % 16 + 1;
        size_t numSigned = rand_gen() % numAll + 1;

        libBLS::Dkg dkg_te( numSigned, numAll );

        std::vector< uint8_t > message = randomByteVec( 64 );

        keys keys = generateKeys( numSigned, numAll );

        libBLS::Ciphertext cypher =
            libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic );

        std::vector< libBLS::TEPublicKeyShare > public_key_shares;
        for ( size_t i = 0; i < numAll; i++ ) {
            public_key_shares.emplace_back( libBLS::TEPublicKeyShare( keys.secretKeys[i] ) );
        }

        for ( size_t i = 0; i < numAll - numSigned; ++i ) {
            size_t ind4del = rand_gen() % keys.secretKeys.size();
            auto pos4del = keys.secretKeys.begin();
            advance( pos4del, ind4del );
            keys.secretKeys.erase( pos4del );
            auto pos2 = public_key_shares.begin();
            advance( pos2, ind4del );
            public_key_shares.erase( pos2 );
        }

        for ( const auto& cipheredKey : cypher.getKeys() ) {
            libBLS::TEDecryptSet decrSet( numSigned, numAll );
            for ( size_t i = 0; i < numSigned; i++ ) {
                libBLS::TEDecryptionShare decr_share =
                    libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[i] );
                libBLS::ThresholdEncryption::validateDecryptionShare(
                    cipheredKey, decr_share, public_key_shares.at( i ) );
                decrSet.addValidatedDecryptShare( decr_share );
            }

            libBLS::AES256Key key_decrypted =
                libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decrSet );

            libBLS::ThresholdEncryption::validateCombinedDecryption(
                cypher, key_decrypted, keys.commonPublic );

            std::vector< uint8_t > decipheredMsg =
                libBLS::ThresholdEncryption::decrypt( cypher, key_decrypted );
            BOOST_REQUIRE( decipheredMsg == message );
        }
    }
}


BOOST_AUTO_TEST_CASE( TEFailingValidation ) {
    for ( size_t i = 0; i < 10; ++i ) {
        size_t numAll = rand_gen() % 16 + 1;
        size_t numSigned = rand_gen() % numAll + 1;

        libBLS::Dkg dkg_te( numSigned, numAll );

        std::vector< uint8_t > message = randomByteVec( 100 );

        keys keys = generateKeys( numSigned, numAll );

        std::vector< libBLS::TEPublicKeyShare > public_key_shares;
        for ( size_t i = 0; i < numAll; i++ ) {
            public_key_shares.emplace_back( libBLS::TEPublicKeyShare( keys.secretKeys[i] ) );
        }

        for ( size_t i = 0; i < numAll - numSigned; ++i ) {
            size_t ind4del = rand_gen() % keys.secretKeys.size();
            auto pos4del = keys.secretKeys.begin();
            advance( pos4del, ind4del );
            keys.secretKeys.erase( pos4del );
            auto pos2 = public_key_shares.begin();
            advance( pos2, ind4del );
            public_key_shares.erase( pos2 );
        }

        libBLS::Ciphertext cypher =
            libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic );

        libBLS::CipheredKey bad_key = cypher.keys[0];
        bad_key.V[0] = ( bad_key.V[0] + 1 ) % 256;  // spoil the ciphered key
        BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateEncryption( bad_key ),
            libBLS::ThresholdUtils::IsNotWellFormed );
        for ( const auto& cipheredKey : cypher.getKeys() ) {
            libBLS::ThresholdEncryption::validateEncryption( cipheredKey );

            libBLS::TEDecryptSet decrSet( numSigned, numAll );
            for ( size_t i = 0; i < numSigned; i++ ) {
                libBLS::TEDecryptionShare decr_share =
                    libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[i] );
                libBLS::ThresholdEncryption::validateDecryptionShare(
                    cipheredKey, decr_share, public_key_shares.at( i ) );

                decrSet.addValidatedDecryptShare( decr_share );
            }
            libBLS::AES256Key key_decrypted =
                libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decrSet );

            // change some bytes from key_decrypted
            libBLS::AES256Key copy = key_decrypted;
            copy[0] = ( key_decrypted[0] + 1 ) % 256;
            // this can throw either runtime_exception OR IsNotWellFormed. depends on AES content
            BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateCombinedDecryption(
                                     cypher, copy, keys.commonPublic ),
                std::exception );

            BOOST_REQUIRE_THROW(
                libBLS::ThresholdEncryption::decrypt( cypher, copy ), std::runtime_error );
        }
    }
}


BOOST_AUTO_TEST_CASE( WrappersFromString ) {
    for ( size_t i = 0; i < 100; i++ ) {
        size_t numAll = rand_gen() % 16 + 1;
        size_t numSigned = rand_gen() % numAll + 1;

        libBLS::algebra::G2Point test0 = libBLS::algebra::G2Point::random();
        libBLS::TEPublicKey common_pkey( test0 );

        libBLS::TEPublicKey common_pkey_from_str(
            common_pkey.toString( libBLS::Base::HEXA ), libBLS::Base::HEXA );
        BOOST_REQUIRE( common_pkey.getPublicKeyRaw() == common_pkey_from_str.getPublicKeyRaw() );

        libBLS::algebra::FrScalar test = libBLS::algebra::FrScalar::random();
        libBLS::TEPrivateKey private_key( test );

        libBLS::algebra::FrScalar test2 = libBLS::algebra::FrScalar::random();
        size_t signer = rand_gen() % numAll + 1;
        libBLS::TEPrivateKeyShare pr_key_share( test2, signer, numSigned, numAll );

        std::string a( pr_key_share.toString( libBLS::Base::HEXA ) );
        libBLS::TEPrivateKeyShare pr_key_share_from_str(
            a, libBLS::Base::HEXA, signer, numSigned, numAll );
        BOOST_REQUIRE(
            pr_key_share.getPrivateKeyRaw() == pr_key_share_from_str.getPrivateKeyRaw() );
    }
}

BOOST_AUTO_TEST_CASE( ThresholdEncryptionWithDKG ) {
    for ( size_t i = 0; i < 10; i++ ) {
        size_t numAll = rand_gen() % 15 + 2;
        size_t numSigned = rand_gen() % numAll + 1;
        std::vector< std::vector< libBLS::algebra::FrScalar > > secret_shares_all;
        std::vector< std::vector< libBLS::algebra::G2Point > > public_shares_all;
        std::vector< libBLS::DKGTEWrapper > dkgs;
        std::vector< libBLS::TEPrivateKeyShare > skeys;
        std::vector< libBLS::TEPublicKeyShare > pkeys;

        for ( size_t i = 0; i < numAll; i++ ) {
            libBLS::DKGTEWrapper dkg_wrap( numSigned, numAll );

            libBLS::Dkg dkg_te( numSigned, numAll );
            std::vector< libBLS::algebra::FrScalar > poly = dkg_te.GeneratePolynomial();
            auto shared_poly = std::make_shared< std::vector< libBLS::algebra::FrScalar > >( poly );
            dkg_wrap.setDKGSecret( shared_poly );

            dkgs.push_back( dkg_wrap );
            std::shared_ptr< std::vector< libBLS::algebra::FrScalar > > secret_shares_ptr =
                dkg_wrap.createDKGSecretShares();
            std::shared_ptr< std::vector< libBLS::algebra::G2Point > > public_shares_ptr =
                dkg_wrap.createDKGPublicShares();
            secret_shares_all.push_back( *secret_shares_ptr );
            public_shares_all.push_back( *public_shares_ptr );
        }

        for ( size_t i = 0; i < numAll; i++ )
            for ( size_t j = 0; j < numAll; j++ ) {
                BOOST_REQUIRE( dkgs.at( i ).VerifyDKGShare( j, secret_shares_all.at( i ).at( j ),
                    std::make_shared< std::vector< libBLS::algebra::G2Point > >(
                        public_shares_all.at( i ) ) ) );
            }

        std::vector< std::vector< libBLS::algebra::FrScalar > > secret_key_shares;

        for ( size_t i = 0; i < numAll; i++ ) {
            std::vector< libBLS::algebra::FrScalar > secret_key_contribution;
            for ( size_t j = 0; j < numAll; j++ ) {
                secret_key_contribution.push_back( secret_shares_all.at( j ).at( i ) );
            }
            secret_key_shares.push_back( secret_key_contribution );
        }

        for ( size_t i = 0; i < numAll; i++ ) {
            libBLS::TEPrivateKeyShare pkey_share = dkgs.at( i ).CreateTEPrivateKeyShare(
                i + 1, std::make_shared< std::vector< libBLS::algebra::FrScalar > >(
                           secret_key_shares.at( i ) ) );
            skeys.push_back( pkey_share );
            pkeys.push_back( libBLS::TEPublicKeyShare( pkey_share ) );
        }

        libBLS::TEPublicKey common_public = libBLS::DKGTEWrapper::CreateTEPublicKey(
            std::make_shared< std::vector< std::vector< libBLS::algebra::G2Point > > >(
                public_shares_all ),
            numSigned, numAll );

        std::vector< uint8_t > message;
        size_t msg_length = rand_gen() % 800;

        for ( size_t length = 0; length < msg_length; ++length ) {
            message.push_back( rand_gen() % 256 );
        }

        libBLS::Ciphertext cypher = libBLS::ThresholdEncryption::encrypt( message, common_public );

        for ( size_t i = 0; i < numAll - numSigned; ++i ) {
            size_t ind4del = rand_gen() % secret_shares_all.size();
            auto pos4del = secret_shares_all.begin();
            advance( pos4del, ind4del );
            secret_shares_all.erase( pos4del );
            auto pos2 = public_shares_all.begin();
            advance( pos2, ind4del );
            public_shares_all.erase( pos2 );
        }

        for ( const auto& cipheredKey : cypher.getKeys() ) {
            libBLS::ThresholdEncryption::validateEncryption( cipheredKey );

            libBLS::TEDecryptSet decrSet( numSigned, numAll );
            for ( size_t i = 0; i < numSigned; i++ ) {
                libBLS::TEDecryptionShare decr_share =
                    libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, skeys[i] );

                libBLS::ThresholdEncryption::validateDecryptionShare(
                    cipheredKey, decr_share, pkeys[i] );

                decrSet.addValidatedDecryptShare( decr_share );
            }

            libBLS::AES256Key key_deciphered =
                libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decrSet );

            libBLS::ThresholdEncryption::validateCombinedDecryption(
                cypher, key_deciphered, common_public );

            std::vector< uint8_t > decipheredMsg =
                libBLS::ThresholdEncryption::decrypt( cypher, key_deciphered );
            BOOST_REQUIRE( decipheredMsg == message );
        }
    }
}

BOOST_AUTO_TEST_CASE( ThresholdEncryptionV1WireRoundTrip ) {
    const size_t numAll = 4;
    const size_t numSigned = 3;
    keys keys = generateKeys( numSigned, numAll );

    const std::vector< uint8_t > message = {
        'v', '1', '-', 'w', 'i', 'r', 'e', '-', 'r', 'o', 'u', 'n', 'd', 't', 'r', 'i', 'p' };
    const std::vector< uint8_t > aesAad = { 0xDE, 0xAD, 0xBE, 0xEF };
    const std::vector< uint8_t > teAad = { 0x01, 0x02, 0x03, 0x04 };

    libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V1 );
    metaData.associatedDataAesGcm = aesAad;
    metaData.associatedDataTE = teAad;

    auto decryptSerializedV1 = [&]( const libBLS::Ciphertext& encrypted ) {
        BOOST_REQUIRE( encrypted.getVersion() == libBLS::TEVersion::V1 );
        for ( const auto& cipheredKey : encrypted.getKeys() ) {
            BOOST_REQUIRE( cipheredKey.getVersion() == libBLS::TEVersion::V1 );
        }

        const std::vector< uint8_t > wireBytes = encrypted.toBytes();
        const libBLS::Ciphertext restored = libBLS::Ciphertext::fromBytes( wireBytes );
        BOOST_REQUIRE( restored.getVersion() == libBLS::TEVersion::V1 );
        BOOST_REQUIRE( restored.getKeys().size() == size_t{ 1 } );
        BOOST_REQUIRE( restored.getKeys()[0].getVersion() == libBLS::TEVersion::V1 );

        const auto& cipheredKey = restored.getKeys()[0];
        libBLS::ThresholdEncryption::validateEncryption( cipheredKey, &teAad );

        libBLS::TEDecryptSet decryptSet( numSigned, numAll );
        for ( size_t i = 0; i < numSigned; ++i ) {
            libBLS::TEDecryptionShare share = libBLS::ThresholdEncryption::partialDecrypt(
                cipheredKey, keys.secretKeys[i] );
            libBLS::ThresholdEncryption::validateDecryptionShare(
                cipheredKey, share, keys.publicKeys[i], &teAad );
            decryptSet.addValidatedDecryptShare( share );
        }

        const libBLS::AES256Key recoveredKey =
            libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decryptSet );
        BOOST_REQUIRE( libBLS::ThresholdEncryption::validateAndDecrypt(
                           restored, recoveredKey, keys.commonPublic, aesAad ) == message );
    };

    // Ordinary encryption emits the current V1 threshold-encryption format.
    const libBLS::Ciphertext randomized =
        libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, metaData );
    decryptSerializedV1( randomized );

    // Deterministic encryption also emits V1 and remains deterministic across calls.
    libBLS::Seed256 seed{};
    seed.data.fill( 0x5A );
    const libBLS::Ciphertext deterministic1 =
        libBLS::ThresholdEncryption::encryptDeterministic(
            message, keys.commonPublic, seed, metaData );
    const libBLS::Ciphertext deterministic2 =
        libBLS::ThresholdEncryption::encryptDeterministic(
            message, keys.commonPublic, seed, metaData );
    BOOST_REQUIRE( deterministic1.toBytes() == deterministic2.toBytes() );
    decryptSerializedV1( deterministic1 );
}

BOOST_AUTO_TEST_CASE( ThresholdEncryptionV0SyntheticWrapperRoundTrip ) {
    // End-to-end wrapper verification using a synthetic V0 wire ciphertext.
    // This complements HistoricV0WireFixtures, which uses frozen bytes from
    // the pre-versioning implementation. Exercise the high-level wrappers
    // (partialDecrypt, combineValidatedShares, decrypt, validateAndDecrypt).
    size_t numAll = 4;
    size_t numSigned = 3;

    keys keys = generateKeys( numSigned, numAll );
    std::vector< uint8_t > message = randomByteVec( 80 );

    libBLS::AES256Key originalKey;
    RAND_bytes( originalKey.data(), originalKey.size() );

    // Build V0 CipheredKey manually using legacy ASCII hex masking
    libBLS::algebra::FrScalar r = libBLS::algebra::FrScalar::random();
    libBLS::algebra::G2Point U = r * libBLS::algebra::G2Point::generator();
    U.toAffineCoordinates();
    libBLS::algebra::G2Point Y = r * keys.commonPublic.getPublicKeyRaw();
    std::string hashHex = libBLS::TE::Hash( Y );

    // build key using hexadecimal chars instead of bytes (V0)
    libBLS::AES256Key v0Mask =
        libBLS::TE::deriveMaskFromHash( hashHex, libBLS::TEVersion::V0 );
    libBLS::AES256Key V_v0;
    for ( size_t i = 0; i < libBLS::AES_256_KEY_SIZE_BYTES; ++i ) {
        V_v0[i] = originalKey[i] ^ v0Mask[i];
    }

    libBLS::algebra::G1Point H = libBLS::TE::HashToGroup( U, V_v0, nullptr );
    libBLS::algebra::G1Point W = r * H;
    libBLS::CipheredKey cipheredKeyV0( U, V_v0, W, true, libBLS::TEVersion::V0 );

    // Encrypt payload with AES-GCM (legacy V0 AES structure with rand secret appended)
    libBLS::algebra::FrScalar randSecretScalar = r;
    std::vector< uint8_t > randSecretBytes = randSecretScalar.toByteVector();
    std::vector< uint8_t > payloadWithSecret = message;
    payloadWithSecret.insert(
        payloadWithSecret.end(), randSecretBytes.begin(), randSecretBytes.end() );

    libBLS::AesGcmCipher aesGcm( originalKey, libBLS::AesGcmVersion::V0 );
    std::vector< uint8_t > encryptedData = aesGcm.encrypt( payloadWithSecret );

    // Assemble legacy V0 wire bytes: [0x01 (1 key)][CipheredKey bytes][encryptedData]
    std::vector< uint8_t > v0WireBytes;
    v0WireBytes.push_back( 0x01 );
    auto ckV0Bytes = cipheredKeyV0.toBytes();
    v0WireBytes.insert( v0WireBytes.end(), ckV0Bytes.begin(), ckV0Bytes.end() );
    v0WireBytes.insert( v0WireBytes.end(), encryptedData.begin(), encryptedData.end() );

    // 1. Import via Ciphertext::fromBytes
    libBLS::Ciphertext importedCiphertext = libBLS::Ciphertext::fromBytes( v0WireBytes );
    BOOST_REQUIRE( importedCiphertext.getVersion() == libBLS::TEVersion::V0 );
    BOOST_REQUIRE_EQUAL( importedCiphertext.getKeys().size(), size_t{ 1 } );
    BOOST_REQUIRE( importedCiphertext.getKeys()[0].getVersion() == libBLS::TEVersion::V0 );

    // 2. Validate encryption
    libBLS::ThresholdEncryption::validateEncryption( importedCiphertext.getKeys()[0] );

    // 3. Partial decrypt with shares
    libBLS::TEDecryptSet decrSet( numSigned, numAll );
    std::vector< libBLS::TEPublicKeyShare > pubKeyShares;
    for ( size_t i = 0; i < numSigned; ++i ) {
        pubKeyShares.emplace_back( libBLS::TEPublicKeyShare( keys.secretKeys[i] ) );
        libBLS::TEDecryptionShare share = libBLS::ThresholdEncryption::partialDecrypt(
            importedCiphertext.getKeys()[0], keys.secretKeys[i] );
        libBLS::ThresholdEncryption::validateDecryptionShare(
            importedCiphertext.getKeys()[0], share, pubKeyShares.back() );
        decrSet.addValidatedDecryptShare( share );
    }

    // 4. Combine shares -> recovers original AES key
    libBLS::AES256Key recoveredKey =
        libBLS::ThresholdEncryption::combineValidatedShares( importedCiphertext.getKeys()[0], decrSet );
    BOOST_REQUIRE( recoveredKey == originalKey );

    // 5. Decrypt payload. The public decrypt API validates the AES ciphertext and
    // removes the internal random secret before returning the original message.
    std::vector< uint8_t > decryptedMessage =
        libBLS::ThresholdEncryption::decrypt( importedCiphertext, recoveredKey );
    BOOST_REQUIRE( decryptedMessage == message );

    // 6. Validate the recovered AES key against the original public key. The
    // validation API checks the internal random secret before returning the message.
    std::vector< uint8_t > validatedMessage = libBLS::ThresholdEncryption::validateAndDecrypt(
        importedCiphertext, recoveredKey, keys.commonPublic );
    BOOST_REQUIRE( validatedMessage == message );
}

BOOST_AUTO_TEST_CASE( ThresholdEncryptionDeterministicEncryptionVersionProfiles ) {
    const size_t numAll = 4;
    const size_t numSigned = 3;
    keys keys = generateKeys( numSigned, numAll );
    const std::vector< uint8_t > message = {
        'p', 'r', 'o', 'f', 'i', 'l', 'e', '-', 'v', 'e', 'r', 's', 'i', 'o', 'n' };

    libBLS::Seed256 seed{};
    seed.data.fill( 0x37 );

    libBLS::EncryptMetaData v0MetaData( libBLS::EncryptionVersion::V0 );
    const libBLS::Ciphertext v0Ciphertext = libBLS::ThresholdEncryption::encryptDeterministic(
        message, keys.commonPublic, seed, v0MetaData );
    const libBLS::Ciphertext v0CiphertextAgain =
        libBLS::ThresholdEncryption::encryptDeterministic(
            message, keys.commonPublic, seed, v0MetaData );

    BOOST_REQUIRE( v0Ciphertext.getVersion() == libBLS::TEVersion::V0 );
    BOOST_REQUIRE( v0Ciphertext.getKeys()[0].getVersion() == libBLS::TEVersion::V0 );
    BOOST_REQUIRE( v0Ciphertext.toBytes() == v0CiphertextAgain.toBytes() );

    // The same profile can be selected for ordinary encryption when a caller
    // deliberately needs to produce a legacy V0 wire ciphertext for an old
    // reader. The AES IV version has no effect on this randomized path, but
    // the TE masking and wire version do.
    const libBLS::Ciphertext v0RandomCiphertext =
        libBLS::ThresholdEncryption::encrypt( message, keys.commonPublic, v0MetaData );
    BOOST_REQUIRE( v0RandomCiphertext.getVersion() == libBLS::TEVersion::V0 );
    BOOST_REQUIRE( v0RandomCiphertext.getKeys()[0].getVersion() == libBLS::TEVersion::V0 );

    libBLS::EncryptMetaData v1MetaData( libBLS::EncryptionVersion::V1 );
    const libBLS::Ciphertext v1Ciphertext = libBLS::ThresholdEncryption::encryptDeterministic(
        message, keys.commonPublic, seed, v1MetaData );
    BOOST_REQUIRE( v1Ciphertext.getVersion() == libBLS::TEVersion::V1 );
    BOOST_REQUIRE( v1Ciphertext.getKeys()[0].getVersion() == libBLS::TEVersion::V1 );
    BOOST_REQUIRE( v0Ciphertext.toBytes() != v1Ciphertext.toBytes() );

    const libBLS::Ciphertext restoredV0 = libBLS::Ciphertext::fromBytes( v0Ciphertext.toBytes() );
    const auto& cipheredKey = restoredV0.getKeys().front();
    libBLS::TEDecryptSet decryptSet( numSigned, numAll );
    for ( size_t i = 0; i < numSigned; ++i ) {
        const auto share = libBLS::ThresholdEncryption::partialDecrypt(
            cipheredKey, keys.secretKeys[i] );
        decryptSet.addValidatedDecryptShare( share );
    }
    const libBLS::AES256Key recoveredKey =
        libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decryptSet );
    BOOST_REQUIRE( libBLS::ThresholdEncryption::validateAndDecrypt(
                       restoredV0, recoveredKey, keys.commonPublic ) == message );
}

BOOST_AUTO_TEST_CASE( HistoricV0WireFixtures ) {
    const auto privateKey1 = libBLS::TEPrivateKey(
        libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::PRIVATE_KEY_1 ) );
    const auto privateKey2 = libBLS::TEPrivateKey(
        libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::PRIVATE_KEY_2 ) );
    const libBLS::TEPublicKey publicKey1( privateKey1 );
    const libBLS::TEPublicKey publicKey2( privateKey2 );

    const std::vector< uint8_t > aesAad = libBLS::ThresholdUtils::hexCStringToBytes(
        legacy_v0_fixtures::AES_AAD );
    const std::vector< uint8_t > teAad = libBLS::ThresholdUtils::hexCStringToBytes(
        legacy_v0_fixtures::TE_AAD );
    const std::vector< uint8_t > wrongAesAad = { 0x10, 0x20, 0x30, 0x40 };
    const std::vector< uint8_t > wrongTeAad = { 0xAA, 0xBB, 0xCC, 0xDD };

    auto recoverKey = []( const libBLS::CipheredKey& cipheredKey,
                           const libBLS::TEPrivateKey& privateKey,
                           const std::vector< uint8_t >* associatedDataTE ) {
        libBLS::ThresholdEncryption::validateEncryption( cipheredKey, associatedDataTE );

        libBLS::TEPrivateKeyShare privateShare(
            privateKey.getPrivateKeyRaw(), 1, 1, 1 );
        libBLS::TEPublicKeyShare publicShare( privateShare );
        libBLS::TEDecryptionShare decryptionShare =
            libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, privateShare );
        libBLS::ThresholdEncryption::validateDecryptionShare(
            cipheredKey, decryptionShare, publicShare, associatedDataTE );

        libBLS::TEDecryptSet decryptionSet( 1, 1 );
        decryptionSet.addValidatedDecryptShare( decryptionShare );
        return libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decryptionSet );
    };

    // Frozen one-key V0 bytes generated by the pre-versioning implementation.
    const std::vector< uint8_t > oneKeyNoAadBytes =
        libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::ONE_KEY_NO_AAD );
    const libBLS::Ciphertext oneKeyNoAad =
        libBLS::Ciphertext::fromBytes( oneKeyNoAadBytes );
    BOOST_REQUIRE( oneKeyNoAad.getVersion() == libBLS::TEVersion::V0 );
    BOOST_REQUIRE_EQUAL( oneKeyNoAad.getKeys().size(), size_t{ 1 } );

    const auto oneKeyNoAadRecovered =
        recoverKey( oneKeyNoAad.getKeys()[0], privateKey1, nullptr );
    const std::string oneKeyNoAadMessageString = legacy_v0_fixtures::ONE_KEY_NO_AAD_MESSAGE;
    const std::vector< uint8_t > oneKeyNoAadMessage(
        oneKeyNoAadMessageString.begin(), oneKeyNoAadMessageString.end() );
    BOOST_REQUIRE( libBLS::ThresholdEncryption::validateAndDecrypt(
                       oneKeyNoAad, oneKeyNoAadRecovered, publicKey1 ) == oneKeyNoAadMessage );

    // Frozen one-key V0 bytes with both AES-GCM and TE associated data.
    const std::vector< uint8_t > oneKeyAadBytes =
        libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::ONE_KEY_AAD );
    const libBLS::Ciphertext oneKeyAad = libBLS::Ciphertext::fromBytes( oneKeyAadBytes );
    BOOST_REQUIRE( oneKeyAad.getVersion() == libBLS::TEVersion::V0 );
    BOOST_REQUIRE_EQUAL( oneKeyAad.getKeys().size(), size_t{ 1 } );

    const auto oneKeyAadRecovered =
        recoverKey( oneKeyAad.getKeys()[0], privateKey1, &teAad );
    const std::string oneKeyAadMessageString = legacy_v0_fixtures::ONE_KEY_AAD_MESSAGE;
    const std::vector< uint8_t > oneKeyAadMessage(
        oneKeyAadMessageString.begin(), oneKeyAadMessageString.end() );
    BOOST_REQUIRE( libBLS::ThresholdEncryption::validateAndDecrypt(
                       oneKeyAad, oneKeyAadRecovered, publicKey1, aesAad ) == oneKeyAadMessage );
    BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateEncryption(
                             oneKeyAad.getKeys()[0], &wrongTeAad ),
        libBLS::ThresholdUtils::IsNotWellFormed );
    BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateAndDecrypt(
                             oneKeyAad, oneKeyAadRecovered, publicKey1, wrongAesAad ),
        std::runtime_error );
    BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateAndDecrypt(
                             oneKeyAad, oneKeyAadRecovered, publicKey1 ),
        std::runtime_error );

    // Frozen two-key V0 bytes with both AES-GCM and TE associated data. Each
    // embedded key is recovered with its corresponding legacy private key.
    const std::vector< uint8_t > twoKeyAadBytes =
        libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::TWO_KEY_AAD );
    const libBLS::Ciphertext twoKeyAad = libBLS::Ciphertext::fromBytes( twoKeyAadBytes );
    BOOST_REQUIRE( twoKeyAad.getVersion() == libBLS::TEVersion::V0 );
    BOOST_REQUIRE_EQUAL( twoKeyAad.getKeys().size(), size_t{ 2 } );

    const std::array< const libBLS::TEPrivateKey*, 2 > privateKeys = {
        &privateKey1, &privateKey2 };
    const std::array< const libBLS::TEPublicKey*, 2 > publicKeys = {
        &publicKey1, &publicKey2 };
    const std::string twoKeyAadMessageString = legacy_v0_fixtures::TWO_KEY_AAD_MESSAGE;
    const std::vector< uint8_t > twoKeyAadMessage(
        twoKeyAadMessageString.begin(), twoKeyAadMessageString.end() );

    for ( size_t keyIndex = 0; keyIndex < twoKeyAad.getKeys().size(); ++keyIndex ) {
        const auto recoveredKey =
            recoverKey( twoKeyAad.getKeys()[keyIndex], *privateKeys[keyIndex], &teAad );
        libBLS::Ciphertext singleKeyCiphertext = twoKeyAad;
        singleKeyCiphertext.keepKey( keyIndex );
        BOOST_REQUIRE( libBLS::ThresholdEncryption::validateAndDecrypt(
                           singleKeyCiphertext, recoveredKey, *publicKeys[keyIndex], aesAad ) ==
            twoKeyAadMessage );
    }
}

// Callers that re-execute historic encryptions need the V0 profile to keep producing exactly the
// bytes of the pre-versioning implementation, so compare with its frozen output.
BOOST_AUTO_TEST_CASE( HistoricV0EncryptionIsByteIdentical ) {
    const libBLS::TEPublicKey publicKey1( libBLS::TEPrivateKey(
        libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::PRIVATE_KEY_1 ) ) );
    const libBLS::TEPublicKey publicKey2( libBLS::TEPrivateKey(
        libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::PRIVATE_KEY_2 ) ) );

    const std::vector< uint8_t > seedBytes =
        libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::SEED );
    libBLS::Seed256 seed{};
    BOOST_REQUIRE_EQUAL( seedBytes.size(), seed.data.size() );
    std::copy( seedBytes.begin(), seedBytes.end(), seed.data.begin() );

    auto encryptV0 = [&seed]( const std::string& message,
                         const std::vector< libBLS::TEPublicKey >& publicKeys, bool withAad ) {
        libBLS::EncryptMetaData metaData( libBLS::EncryptionVersion::V0 );
        if ( withAad ) {
            metaData.associatedDataAesGcm =
                libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::AES_AAD );
            metaData.associatedDataTE =
                libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::TE_AAD );
        }
        const std::vector< uint8_t > messageBytes( message.begin(), message.end() );
        return libBLS::ThresholdEncryption::encryptDeterministic(
            messageBytes, publicKeys, seed, metaData )
            .toBytes();
    };

    BOOST_REQUIRE(
        encryptV0( legacy_v0_fixtures::ONE_KEY_NO_AAD_MESSAGE, { publicKey1 }, false ) ==
        libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::ONE_KEY_NO_AAD ) );
    BOOST_REQUIRE( encryptV0( legacy_v0_fixtures::ONE_KEY_AAD_MESSAGE, { publicKey1 }, true ) ==
                   libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::ONE_KEY_AAD ) );
    BOOST_REQUIRE(
        encryptV0( legacy_v0_fixtures::TWO_KEY_AAD_MESSAGE, { publicKey1, publicKey2 }, true ) ==
        libBLS::ThresholdUtils::hexCStringToBytes( legacy_v0_fixtures::TWO_KEY_AAD ) );
}

BOOST_AUTO_TEST_CASE( CheckSigners ) {
    size_t numAll = rand_gen() % 15 + 2;

    BOOST_REQUIRE_THROW(
        libBLS::ThresholdUtils::checkSigners( 0, numAll ), libBLS::ThresholdUtils::IncorrectInput );

    BOOST_REQUIRE_THROW(
        libBLS::ThresholdUtils::checkSigners( 0, 0 ), libBLS::ThresholdUtils::IncorrectInput );
}

BOOST_AUTO_TEST_CASE( ExceptionsDKGWrappersTest ) {
    size_t numAll = rand_gen() % 15 + 2;
    size_t numSigned = rand_gen() % numAll + 1;

    {
        // zero share
        libBLS::DKGTEWrapper dkg_te( numSigned, numAll );

        libBLS::algebra::FrScalar el = libBLS::algebra::FrScalar::zero();

        BOOST_REQUIRE_THROW( dkg_te.VerifyDKGShare( 1, el, dkg_te.createDKGPublicShares() ),
            libBLS::ThresholdUtils::ZeroSecretKey );
    }

    {
        // null verification vector
        libBLS::DKGTEWrapper dkg_te( numSigned, numAll );

        libBLS::algebra::FrScalar el = libBLS::algebra::FrScalar::random();
        BOOST_REQUIRE_THROW(
            dkg_te.VerifyDKGShare( 1, el, nullptr ), libBLS::ThresholdUtils::IncorrectInput );
    }

    {
        libBLS::DKGTEWrapper dkg_te( numSigned, numAll );

        libBLS::algebra::FrScalar el = libBLS::algebra::FrScalar::random();

        std::vector< libBLS::algebra::G2Point > pub_shares = *dkg_te.createDKGPublicShares();
        pub_shares.erase( pub_shares.begin() );

        BOOST_REQUIRE_THROW(
            dkg_te.VerifyDKGShare(
                1, el, std::make_shared< std::vector< libBLS::algebra::G2Point > >( pub_shares ) ),
            libBLS::ThresholdUtils::IncorrectInput );
    }

    {
        libBLS::DKGTEWrapper dkg_te( numSigned, numAll );
        std::shared_ptr< std::vector< libBLS::algebra::FrScalar > > shares =
            dkg_te.createDKGSecretShares();
        shares = nullptr;
        BOOST_REQUIRE_THROW(
            dkg_te.setDKGSecret( shares ), libBLS::ThresholdUtils::IncorrectInput );
    }

    {
        libBLS::DKGTEWrapper dkg_te( numSigned, numAll );
        dkg_te.createDKGSecretShares();

        std::shared_ptr< std::vector< libBLS::algebra::FrScalar > > v;

        BOOST_REQUIRE_THROW( dkg_te.setDKGSecret( v ), libBLS::ThresholdUtils::IncorrectInput );
    }

    {
        libBLS::DKGTEWrapper dkg_te( numSigned, numAll );
        BOOST_REQUIRE_THROW(
            dkg_te.CreateTEPrivateKeyShare( 1, nullptr ), libBLS::ThresholdUtils::IncorrectInput );
    }

    {
        libBLS::DKGTEWrapper dkg_te( numSigned, numAll );
        auto wrong_size_vector = std::make_shared< std::vector< libBLS::algebra::FrScalar > >();
        wrong_size_vector->resize( numSigned - 1 );
        BOOST_REQUIRE_THROW( dkg_te.CreateTEPrivateKeyShare( 1, wrong_size_vector ),
            libBLS::ThresholdUtils::IncorrectInput );
    }

    {
        libBLS::DKGTEWrapper dkg_te( numSigned, numAll );
        std::shared_ptr< std::vector< libBLS::algebra::FrScalar > > shares;
        BOOST_REQUIRE_THROW(
            dkg_te.setDKGSecret( shares ), libBLS::ThresholdUtils::IncorrectInput );
    }

    {
        libBLS::DKGTEWrapper dkg_te( numSigned, numAll );
        BOOST_REQUIRE_THROW( dkg_te.CreateTEPublicKey( nullptr, numSigned, numAll ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
}

BOOST_AUTO_TEST_CASE( TEPublicKey ) {
    // Well constructed inputs
    for ( size_t i = 0; i < 30; ++i ) {
        libBLS::algebra::FrScalar priv = libBLS::algebra::FrScalar::random();
        libBLS::algebra::G2Point pub = priv * libBLS::algebra::G2Point::generator();

        // consruct from field element
        libBLS::TEPublicKey pkey( pub );
        BOOST_REQUIRE( pkey.getPublicKeyRaw() == pub );

        // construct from vec of hexadecimal strings
        std::vector< std::string > vecOfStrings = pub.toStringVector( libBLS::Base::HEXA );
        libBLS::TEPublicKey pkey2( vecOfStrings, libBLS::Base::HEXA );
        BOOST_REQUIRE( pkey.getPublicKeyRaw() == pkey2.getPublicKeyRaw() );

        // Convert To and From concatenated string
        std::string concatenatedPubKey;
        for ( const auto& str : vecOfStrings ) {
            concatenatedPubKey += str;
        }
        libBLS::TEPublicKey pkey3( concatenatedPubKey, libBLS::Base::HEXA );
        BOOST_REQUIRE( pkey.getPublicKeyRaw() == pkey3.getPublicKeyRaw() );
        std::string concatenatedPubKey2 = pkey3.toString( libBLS::Base::HEXA );
        libBLS::TEPublicKey pkey4( concatenatedPubKey2, libBLS::Base::HEXA );
        BOOST_REQUIRE( pkey.getPublicKeyRaw() == pkey4.getPublicKeyRaw() );

        // construct from private key
        libBLS::TEPrivateKey privKey( priv );
        libBLS::TEPublicKey pkey5( privKey );
        BOOST_REQUIRE( pkey.getPublicKeyRaw() == pkey5.getPublicKeyRaw() );

        // convert To and From array of bytes
        std::array< uint8_t, libBLS::algebra::G2Point::SIZE_BYTES > pubKeyBytes = pub.toByteArray();
        libBLS::TEPublicKey pkey6( pubKeyBytes );
        BOOST_REQUIRE( pkey.getPublicKeyRaw() == pkey6.getPublicKeyRaw() );
        std::array< uint8_t, libBLS::G2_SIZE_BYTES > bytes6 = pkey6.toBytesArray();
        BOOST_REQUIRE( pubKeyBytes == bytes6 );

        // convert To and From vec of bytes
        std::vector< uint8_t > pubKeyBytesVec( pubKeyBytes.begin(), pubKeyBytes.end() );
        libBLS::TEPublicKey pkey7( pubKeyBytesVec );
        BOOST_REQUIRE( pkey.getPublicKeyRaw() == pkey7.getPublicKeyRaw() );
        std::vector< uint8_t > bytes7 = pkey7.toBytesVec();
        BOOST_REQUIRE( pubKeyBytesVec == bytes7 );
    }

    // Exceptions

    // From G2
    {
        // zero public key
        libBLS::algebra::G2Point el = libBLS::algebra::G2Point::identity();
        BOOST_REQUIRE_THROW(
            libBLS::TEPublicKey pkey( el ), libBLS::ThresholdUtils::IsNotWellFormed );
    }

    // From vec of strings
    {
        // Vec has incorrect length
        std::vector< std::string > pkeyStr( { "0", "0", "0" } );
        BOOST_REQUIRE_THROW(
            libBLS::TEPublicKey( std::vector< std::string >( pkeyStr ), libBLS::Base::HEXA ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
    {
        // Components are not 64-char length
        std::vector< std::string > pkeyStr( { "0", "0", "0", "0" } );
        BOOST_REQUIRE_THROW(
            libBLS::TEPublicKey( std::vector< std::string >( pkeyStr ), libBLS::Base::HEXA ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
    {
        // Components are not hexadecimal
        std::vector< std::string > pkeyStr(
            { "PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP",
                randomHexaString( 64 ), randomHexaString( 64 ), randomHexaString( 64 ) } );
        BOOST_REQUIRE_THROW(
            libBLS::TEPublicKey( std::vector< std::string >( pkeyStr ), libBLS::Base::HEXA ),
            libBLS::ThresholdUtils::IncorrectInput );
    }

    // From string
    {
        // string has wrong length
        std::string pkey = "a";
        BOOST_REQUIRE_THROW( libBLS::TEPublicKey p( pkey, libBLS::Base::HEXA ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
    {
        // not hexa
        std::string hexa = randomHexaString( 256 );
        spoilRandomChar( hexa, 1, 'U' );
        BOOST_REQUIRE_THROW( libBLS::TEPublicKey p( hexa, libBLS::Base::HEXA ),
            libBLS::ThresholdUtils::IncorrectInput );
    }

    // From byte vector
    {
        // wrong size
        // necessary length + 1
        std::vector< uint8_t > randBytes = randomByteVec( libBLS::G2_SIZE_BYTES + 1 );
        BOOST_REQUIRE_THROW(
            libBLS::TEPublicKey p( randBytes ), libBLS::ThresholdUtils::IncorrectInput );
        // necessary length - 1
        std::vector< uint8_t > randBytes2 = randomByteVec( libBLS::G2_SIZE_BYTES - 1 );
        BOOST_REQUIRE_THROW(
            libBLS::TEPublicKey p( randBytes2 ), libBLS::ThresholdUtils::IncorrectInput );
        // length 0
        std::vector< uint8_t > randBytes3;
        BOOST_REQUIRE_THROW(
            libBLS::TEPublicKey p( randBytes3 ), libBLS::ThresholdUtils::IncorrectInput );
    }
}


BOOST_AUTO_TEST_CASE( TEPublicKeyShare ) {
    size_t signer = 1;
    size_t numSigned = 10;
    size_t numAll = 15;

    // Well constructed inputs
    for ( size_t i = 0; i < 10; ++i ) {
        libBLS::algebra::FrScalar priv = libBLS::algebra::FrScalar::random();
        libBLS::algebra::G2Point pub = priv * libBLS::algebra::G2Point::generator();

        // construct from field element
        libBLS::TEPublicKeyShare pkey( pub, signer, numSigned, numAll );
        BOOST_REQUIRE( pkey.getPublicKeyRaw() == pub );

        // construct from private key
        libBLS::TEPrivateKeyShare privKey( priv, signer, numSigned, numAll );
        libBLS::TEPublicKeyShare pkey2( privKey );
        BOOST_REQUIRE( pkey.getPublicKeyRaw() == pkey2.getPublicKeyRaw() );

        // convert To and From array of bytes
        std::array< uint8_t, libBLS::G2_SIZE_BYTES > pubKeyBytes = pub.toByteArray();
        libBLS::TEPublicKeyShare pkey6( pubKeyBytes, signer, numSigned, numAll );
        BOOST_REQUIRE( pkey.getPublicKeyRaw() == pkey6.getPublicKeyRaw() );
        std::array< uint8_t, libBLS::G2_SIZE_BYTES > bytes6 = pkey6.toBytesArray();
        BOOST_REQUIRE( pubKeyBytes == bytes6 );

        // convert To and From vec of bytes
        std::vector< uint8_t > pubKeyBytesVec( pubKeyBytes.begin(), pubKeyBytes.end() );
        libBLS::TEPublicKeyShare pkey7( pubKeyBytesVec, signer, numSigned, numAll );
        BOOST_REQUIRE( pkey.getPublicKeyRaw() == pkey7.getPublicKeyRaw() );
        std::vector< uint8_t > bytes7 = pkey7.toBytesVec();
        BOOST_REQUIRE( pubKeyBytesVec == bytes7 );
    }

    // Exceptions

    // zero signer index
    {
        libBLS::algebra::FrScalar priv = libBLS::algebra::FrScalar::random();
        libBLS::algebra::G2Point pub = priv * libBLS::algebra::G2Point::generator();
        std::array< uint8_t, libBLS::G2_SIZE_BYTES > pubKeyBytes = pub.toByteArray();
        std::vector< uint8_t > pubKeyBytesVec( pubKeyBytes.begin(), pubKeyBytes.end() );

        BOOST_REQUIRE_THROW( libBLS::TEPublicKeyShare pkey( pub, 0, numSigned, numAll ),
            libBLS::ThresholdUtils::IncorrectInput );
        BOOST_REQUIRE_THROW(
            libBLS::TEPublicKeyShare pkey( pubKeyBytes, 0, numSigned, numAll ),
            libBLS::ThresholdUtils::IncorrectInput );
        BOOST_REQUIRE_THROW(
            libBLS::TEPublicKeyShare pkey( pubKeyBytesVec, 0, numSigned, numAll ),
            libBLS::ThresholdUtils::IncorrectInput );
    }

    // From G2
    {
        // zero public key
        libBLS::algebra::G2Point el = libBLS::algebra::G2Point::identity();
        BOOST_REQUIRE_THROW( libBLS::TEPublicKeyShare pkey( el, signer, numSigned, numAll ),
            libBLS::ThresholdUtils::IsNotWellFormed );
    }

    // From byte vector
    {
        // wrong size
        // necessary length + 1
        std::vector< uint8_t > randBytes = randomByteVec( libBLS::G2_SIZE_BYTES + 1 );
        BOOST_REQUIRE_THROW( libBLS::TEPublicKeyShare p( randBytes, signer, numSigned, numAll ),
            libBLS::ThresholdUtils::IncorrectInput );
        // necessary length - 1
        std::vector< uint8_t > randBytes2 = randomByteVec( libBLS::G2_SIZE_BYTES - 1 );
        BOOST_REQUIRE_THROW( libBLS::TEPublicKeyShare p( randBytes2, signer, numSigned, numAll ),
            libBLS::ThresholdUtils::IncorrectInput );
        // length 0
        std::vector< uint8_t > randBytes3;
        BOOST_REQUIRE_THROW( libBLS::TEPublicKeyShare p( randBytes3, signer, numSigned, numAll ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
}


BOOST_AUTO_TEST_CASE( TEPrivateKey ) {
    // Well constructed inputs
    for ( size_t i = 0; i < 10; ++i ) {
        libBLS::algebra::FrScalar priv = libBLS::algebra::FrScalar::random();

        // consruct from field element
        libBLS::TEPrivateKey pkey( priv );
        BOOST_REQUIRE( pkey.getPrivateKeyRaw() == priv );

        // construct from hexadecimal string
        std::string stringField = priv.toString( libBLS::Base::HEXA );
        libBLS::TEPrivateKey pkey2( stringField, libBLS::Base::HEXA );
        BOOST_REQUIRE( pkey.getPrivateKeyRaw() == pkey2.getPrivateKeyRaw() );

        // to and from string
        std::string stringField2 = pkey.toString( libBLS::Base::HEXA );
        libBLS::TEPrivateKey pkey3( stringField2, libBLS::Base::HEXA );
        BOOST_REQUIRE( pkey3.getPrivateKeyRaw() == pkey2.getPrivateKeyRaw() );

        // convert To and From array of bytes
        std::array< uint8_t, libBLS::MAX_FIELD_ELEMENT_SIZE_BYTES > privBytes = priv.toByteArray();
        libBLS::TEPrivateKey pkey4( privBytes );
        BOOST_REQUIRE( pkey.getPrivateKeyRaw() == pkey4.getPrivateKeyRaw() );
        std::array< uint8_t, libBLS::MAX_FIELD_ELEMENT_SIZE_BYTES > bytes4 = pkey4.toBytesArray();
        BOOST_REQUIRE( privBytes == bytes4 );

        // convert To and From vec of bytes
        std::vector< uint8_t > privKeyBytesVec( privBytes.begin(), privBytes.end() );
        libBLS::TEPrivateKey pkey5( privKeyBytesVec );
        BOOST_REQUIRE( pkey.getPrivateKeyRaw() == pkey5.getPrivateKeyRaw() );
        std::vector< uint8_t > bytes5 = pkey5.toBytesVec();
        BOOST_REQUIRE( privKeyBytesVec == bytes5 );
    }


    // Exceptions
    // From field element
    {
        // zero private key
        libBLS::algebra::FrScalar el = libBLS::algebra::FrScalar::zero();
        BOOST_REQUIRE_THROW(
            libBLS::TEPrivateKey pkey( el ), libBLS::ThresholdUtils::ZeroSecretKey );
    }

    // From string
    {
        // string has wrong length
        std::string priv = "aadwad";
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKey pkey( priv, libBLS::Base::HEXA ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
    {
        // not hexa
        std::string hexa = randomHexaString( 64 );
        spoilRandomChar( hexa, 1, 'U' );
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKey pkey( hexa, libBLS::Base::HEXA ),
            libBLS::ThresholdUtils::IncorrectInput );
    }

    // From byte vector
    {
        // wrong size
        // necessary length - 1
        std::vector< uint8_t > randBytes2 =
            randomByteVec( libBLS::MAX_FIELD_ELEMENT_SIZE_BYTES - 1 );
        BOOST_REQUIRE_THROW(
            libBLS::TEPrivateKey pkey( randBytes2 ), libBLS::ThresholdUtils::IncorrectInput );
        // length 0
        std::vector< uint8_t > randBytes3;
        BOOST_REQUIRE_THROW(
            libBLS::TEPrivateKey pkey( randBytes3 ), libBLS::ThresholdUtils::IncorrectInput );
        // no problem if length is higher
    }
}


BOOST_AUTO_TEST_CASE( TEPrivateKeyShare ) {
    // Well constructed inputs
    for ( size_t i = 0; i < 30; ++i ) {
        libBLS::algebra::FrScalar priv = libBLS::algebra::FrScalar::random();
        size_t signer = 1;
        size_t numSigned = 10;
        size_t numAll = 15;

        // consruct from field element
        libBLS::TEPrivateKeyShare share( priv, signer, numSigned, numAll );
        BOOST_REQUIRE( share.getPrivateKeyRaw() == priv );

        // construct from hexadecimal string
        std::string stringField = priv.toString( libBLS::Base::HEXA );
        libBLS::TEPrivateKeyShare share2(
            stringField, libBLS::Base::HEXA, signer, numSigned, numAll );
        BOOST_REQUIRE( share.getPrivateKeyRaw() == share2.getPrivateKeyRaw() );

        // convert To and From array of bytes
        std::array< uint8_t, libBLS::MAX_FIELD_ELEMENT_SIZE_BYTES > privBytes = priv.toByteArray();
        libBLS::TEPrivateKeyShare share3( privBytes, signer, numSigned, numAll );
        BOOST_REQUIRE( share.getPrivateKeyRaw() == share3.getPrivateKeyRaw() );
        std::array< uint8_t, libBLS::MAX_FIELD_ELEMENT_SIZE_BYTES > bytes3 = share3.toBytesArray();
        BOOST_REQUIRE( privBytes == bytes3 );

        // convert To and From vec of bytes
        std::vector< uint8_t > privKeyBytesVec( privBytes.begin(), privBytes.end() );
        libBLS::TEPrivateKeyShare share4( privKeyBytesVec, signer, numSigned, numAll );
        BOOST_REQUIRE( share.getPrivateKeyRaw() == share4.getPrivateKeyRaw() );
        std::vector< uint8_t > bytes4 = share4.toBytesVec();
        BOOST_REQUIRE( privKeyBytesVec == bytes4 );
    }


    // Exceptions

    // zero signer index
    {
        libBLS::algebra::FrScalar priv = libBLS::algebra::FrScalar::random();
        std::string stringField = priv.toString( libBLS::Base::HEXA );
        std::array< uint8_t, libBLS::MAX_FIELD_ELEMENT_SIZE_BYTES > privBytes = priv.toByteArray();
        std::vector< uint8_t > privBytesVec( privBytes.begin(), privBytes.end() );

        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare share( priv, 0, 10, 15 ),
            libBLS::ThresholdUtils::IncorrectInput );
        BOOST_REQUIRE_THROW(
            libBLS::TEPrivateKeyShare share( stringField, libBLS::Base::HEXA, 0, 10, 15 ),
            libBLS::ThresholdUtils::IncorrectInput );
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare share( privBytes, 0, 10, 15 ),
            libBLS::ThresholdUtils::IncorrectInput );
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare share( privBytesVec, 0, 10, 15 ),
            libBLS::ThresholdUtils::IncorrectInput );
    }

    // From field element
    {
        // zero private key
        libBLS::algebra::FrScalar el = libBLS::algebra::FrScalar::zero();
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare share( el, 1, 10, 15 ),
            libBLS::ThresholdUtils::ZeroSecretKey );
    }
    {
        // signer index > total signers
        libBLS::algebra::FrScalar el = libBLS::algebra::FrScalar::random();
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare share( el, 11, 10, 10 ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
    {
        // required signers > total signers
        libBLS::algebra::FrScalar el = libBLS::algebra::FrScalar::random();
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare share( el, 1, 12, 11 ),
            libBLS::ThresholdUtils::IsNotWellFormed );
    }
    {
        // zero required signer & total signers
        libBLS::algebra::FrScalar el = libBLS::algebra::FrScalar::random();
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare share( el, 1, 0, 0 ),
            libBLS::ThresholdUtils::IncorrectInput );
    }

    // From string
    {
        // string has wrong length
        std::string priv = "a";
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare p( priv, libBLS::Base::HEXA, 1, 10, 15 ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
    {
        // not hexa
        std::string hexa = randomHexaString( 64 );
        spoilRandomChar( hexa, 1, 'U' );
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare p( hexa, libBLS::Base::HEXA, 1, 10, 15 ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
    {
        // signer index > total signers
        std::string hexa = randomHexaString( 64 );
        BOOST_REQUIRE_THROW(
            libBLS::TEPrivateKeyShare share( hexa, libBLS::Base::HEXA, 11, 10, 10 ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
    {
        // required signers > total signers
        std::string hexa = randomHexaString( 64 );
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare share( hexa, libBLS::Base::HEXA, 1, 12, 11 ),
            libBLS::ThresholdUtils::IsNotWellFormed );
    }
    {
        // zero required signer & total signers
        std::string hexa = randomHexaString( 64 );
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare share( hexa, libBLS::Base::HEXA, 1, 0, 0 ),
            libBLS::ThresholdUtils::IncorrectInput );
    }

    // From byte vector
    {
        // wrong size
        // necessary length - 1
        std::vector< uint8_t > randBytes2 =
            randomByteVec( libBLS::MAX_FIELD_ELEMENT_SIZE_BYTES - 1 );
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare p( randBytes2, 1, 10, 15 ),
            libBLS::ThresholdUtils::IncorrectInput );
        // length 0
        std::vector< uint8_t > randBytes3;
        BOOST_REQUIRE_THROW( libBLS::TEPrivateKeyShare p( randBytes3, 1, 10, 15 ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
}


BOOST_AUTO_TEST_CASE( TEDecryptionShare ) {
    size_t signer = 1;

    // Well constructed inputs
    for ( size_t i = 0; i < 10; ++i ) {
        libBLS::algebra::G2Point priv = libBLS::algebra::G2Point::random();

        // consruct from field element
        libBLS::TEDecryptionShare share( priv, signer );
        BOOST_REQUIRE( share.getShareRaw() == priv );

        // construct from hexadecimal string
        std::string str = priv.toString( libBLS::Base::HEXA );
        libBLS::TEDecryptionShare share2( str, signer );
        BOOST_REQUIRE( share.getShareRaw() == share2.getShareRaw() );

        std::string str2 = share2.toString();
        libBLS::TEDecryptionShare share3( str2, signer );
        BOOST_REQUIRE( share.getShareRaw() == share3.getShareRaw() );
    }

    // Exceptions
    // From G2
    {
        // zero key
        libBLS::algebra::G2Point el = libBLS::algebra::G2Point::identity();
        BOOST_REQUIRE_THROW( libBLS::TEDecryptionShare share( el, signer ),
            libBLS::ThresholdUtils::IsNotWellFormed );
    }
    // From string
    {
        // tampered string - not hexadecimal
        libBLS::algebra::G2Point el = libBLS::algebra::G2Point::random();

        std::string str = el.toString( libBLS::Base::HEXA );
        str[0] = 'U';  // make it not hexa
        BOOST_REQUIRE_THROW( libBLS::TEDecryptionShare share( str, signer ),
            libBLS::ThresholdUtils::IncorrectInput );

        // string has wrong length
        str[0] = 'A';  // make it hexa again
        str.resize( str.size() - 1 );
        BOOST_REQUIRE_THROW( libBLS::TEDecryptionShare share( str, signer ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
    {
        // zero element
        libBLS::algebra::G2Point el2 = libBLS::algebra::G2Point::identity();
        std::string str2 = el2.toString( libBLS::Base::HEXA );
        BOOST_REQUIRE_THROW( libBLS::TEDecryptionShare share( str2, signer ),
            libBLS::ThresholdUtils::IsNotWellFormed );
    }
    {
        // zero signer index
        libBLS::algebra::G2Point el = libBLS::algebra::G2Point::random();
        BOOST_REQUIRE_THROW( libBLS::TEDecryptionShare share( el, 0 ),
            libBLS::ThresholdUtils::IncorrectInput );
        BOOST_REQUIRE_THROW( libBLS::TEDecryptionShare share( el, 0, false ),
            libBLS::ThresholdUtils::IncorrectInput );

        std::string str = el.toString( libBLS::Base::HEXA );
        BOOST_REQUIRE_THROW( libBLS::TEDecryptionShare share( str, 0 ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
}

BOOST_AUTO_TEST_CASE( TEDecryptSet ) {
    libBLS::TEDecryptSet decrSet( 1, 1 );
    // well constructed inputs
    for ( size_t i = 0; i < 10; ++i ) {
        size_t numAll = rand_gen() % 15 + 2;
        size_t numSigned = rand_gen() % numAll + 1;

        keys keys = generateKeys( numSigned, numAll );

        decrSet = libBLS::TEDecryptSet( numSigned, numAll );
        BOOST_REQUIRE( decrSet.getRequiredSigners() == numSigned );
        BOOST_REQUIRE( decrSet.getTotalSigners() == numAll );


        std::vector< std::pair< libBLS::algebra::G2Point, size_t > > shares;
        for ( size_t i = 1; i < numSigned + 1; ++i ) {
            libBLS::algebra::G2Point group = libBLS::algebra::G2Point::random();
            libBLS::TEDecryptionShare share( group, i );
            BOOST_REQUIRE( decrSet.addValidatedDecryptShare( share ) );
            shares.push_back( std::make_pair( group, i ) );
        }

        BOOST_REQUIRE( decrSet.size() == numSigned );
        BOOST_REQUIRE( decrSet.canMerge() );

        decrSet.markAsMerged();
        BOOST_REQUIRE( decrSet.canMerge() == false );

        std::vector< std::pair< libBLS::algebra::G2Point, size_t > > shares2 =
            decrSet.getThresholdSharesRaw();
        for ( size_t i = 0; i < shares2.size(); ++i ) {
            BOOST_REQUIRE( std::find( shares.begin(), shares.end(), shares2[i] ) != shares.end() );
        }
    }

    // The interpolation input is bounded to the threshold, even when more
    // shares have been collected.
    {
        const size_t requiredSigners = 2;
        const size_t totalSigners = 4;
        libBLS::TEDecryptSet decrSet( requiredSigners, totalSigners );

        decrSet.addValidatedDecryptShare(
            libBLS::TEDecryptionShare( libBLS::algebra::G2Point::random(), 4 ) );
        decrSet.addValidatedDecryptShare(
            libBLS::TEDecryptionShare( libBLS::algebra::G2Point::random(), 2 ) );
        decrSet.addValidatedDecryptShare(
            libBLS::TEDecryptionShare( libBLS::algebra::G2Point::random(), 3 ) );
        decrSet.addValidatedDecryptShare(
            libBLS::TEDecryptionShare( libBLS::algebra::G2Point::random(), 1 ) );

        const auto rawShares = decrSet.getThresholdSharesRaw();
        BOOST_REQUIRE_EQUAL( rawShares.size(), requiredSigners );
        for ( const auto& rawShare : rawShares ) {
            BOOST_REQUIRE( rawShare.second >= size_t{ 1 } );
            BOOST_REQUIRE( rawShare.second <= totalSigners );
        }
    }

    // removing
    {
        libBLS::TEDecryptSet decrSet( 1, 1 );
        libBLS::TEDecryptionShare decr_share( libBLS::algebra::G2Point::random(), 1 );
        decrSet.addValidatedDecryptShare( decr_share );
        BOOST_REQUIRE( decrSet.size() == 1 );
        decrSet.removeDecryptShare( decr_share );
        BOOST_REQUIRE( decrSet.size() == 0 );
    }


    // Exceptions
    {
        // already merged
        BOOST_REQUIRE_THROW( decrSet.addValidatedDecryptShare( libBLS::TEDecryptionShare(
                                 libBLS::algebra::G2Point::random(), 1 ) ),
            libBLS::ThresholdUtils::IncorrectInput );
    }
    {
        // required > all
        BOOST_REQUIRE_THROW(
            libBLS::TEDecryptSet decrSet( 2, 1 ), libBLS::ThresholdUtils::IsNotWellFormed );
    }
    {
        // share signer index > total signers
        libBLS::TEDecryptSet decrSet( 1, 1 );
        libBLS::TEDecryptionShare decr_share( libBLS::algebra::G2Point::random(), 2 );
        BOOST_REQUIRE_THROW(
            decrSet.addValidatedDecryptShare( decr_share ), libBLS::ThresholdUtils::IncorrectInput );
    }
    {
        // set is full
        libBLS::TEDecryptSet decrSet( 1, 1 );
        libBLS::TEDecryptionShare decr_share( libBLS::algebra::G2Point::random(), 1 );
        decrSet.addValidatedDecryptShare( decr_share );
        libBLS::TEDecryptionShare decr_share2( libBLS::algebra::G2Point::random(), 1 );
        BOOST_REQUIRE_THROW(
            decrSet.addValidatedDecryptShare( decr_share2 ), libBLS::ThresholdUtils::IncorrectInput );
    }
}


// Helper function to test a function call against the exception, when ciphertext data is tampered
template < typename ExceptionType >
void exceptionOnTamperedCiphertextData(
    std::function< void( libBLS::Ciphertext& ) > testFunc, size_t dataSize, keys& keys ) {
    libBLS::Ciphertext cipher = generateRandomCiphertext( dataSize, keys );
    for ( auto& cipheredKey : cipher.keys )
        tamperCipheredKeyV( cipheredKey );

    BOOST_REQUIRE_THROW( testFunc( cipher ), ExceptionType );
}

// Helper function to test a function call against the exception, when ciphertext U field is
// tampered
template < typename ExceptionType >
void exceptionOnTamperedCiphertextU(
    std::function< void( libBLS::Ciphertext& ) > testFunc, size_t dataSize, keys& keys ) {
    libBLS::Ciphertext cipher = generateRandomCiphertext( dataSize, keys );

    for ( auto& cipheredKey : cipher.keys )
        cipheredKey.U = libBLS::algebra::G2Point::random();

    BOOST_REQUIRE_THROW( testFunc( cipher ), ExceptionType );
}

// Helper function to test a function call against the exception, when ciphertext W field is
// tampered
template < typename ExceptionType >
void exceptionOnTamperedCiphertextW(
    std::function< void( libBLS::Ciphertext& ) > testFunc, size_t dataSize, keys& keys ) {
    libBLS::Ciphertext cipher = generateRandomCiphertext( dataSize, keys );

    for ( auto& cipheredKey : cipher.keys )
        cipheredKey.W = libBLS::algebra::G1Point::random();

    BOOST_REQUIRE_THROW( testFunc( cipher ), ExceptionType );
}


BOOST_AUTO_TEST_CASE( Encryption ) {
    keys keys = generateKeys( 16, 22 );
    size_t dataSize = 100;

    for ( size_t i = 0; i < 100; ++i ) {
        std::vector< uint8_t > data = randomByteVec( dataSize );
        libBLS::Ciphertext cipher = libBLS::ThresholdEncryption::encrypt( data, keys.commonPublic );

        // should be big enough to contain message and random secret
        BOOST_REQUIRE( cipher.getData().size() >= data.size() + libBLS::RANDOM_SECRET_SIZE_BYTES );

        for ( const auto& cipheredKey : cipher.getKeys() )
            libBLS::ThresholdEncryption::validateEncryption( cipheredKey );
    }

    // Exceptions
    for ( size_t i = 0; i < 40; ++i ) {
        {
            // should not pass pairing validation
            exceptionOnTamperedCiphertextData< libBLS::ThresholdUtils::IsNotWellFormed >(
                []( libBLS::Ciphertext& cipher ) {
                    for ( const auto& cipheredKey : cipher.getKeys() )
                        libBLS::ThresholdEncryption::validateEncryption( cipheredKey );
                },
                dataSize, keys );
        }
        {
            // passed ciphered key has tampered U field
            exceptionOnTamperedCiphertextData< libBLS::ThresholdUtils::IsNotWellFormed >(
                []( libBLS::Ciphertext& cipher ) {
                    for ( const auto& cipheredKey : cipher.getKeys() )
                        libBLS::ThresholdEncryption::validateEncryption( cipheredKey );
                },
                dataSize, keys );
        }
        {
            // passed ciphered key has tampered W field
            exceptionOnTamperedCiphertextData< libBLS::ThresholdUtils::IsNotWellFormed >(
                []( libBLS::Ciphertext& cipher ) {
                    for ( const auto& cipheredKey : cipher.getKeys() )
                        libBLS::ThresholdEncryption::validateEncryption( cipheredKey );
                },
                dataSize, keys );
        }
    }
}

BOOST_AUTO_TEST_CASE( BatchedEncryptionValidation ) {
    std::vector< size_t > batchSizes = { 1, 5, 10, 100 };
    keys keys = generateKeys( 16, 22 );
    size_t dataSize = 100;
    for ( const auto& batchSize : batchSizes ) {
        std::vector< libBLS::CipheredKey > ciphers1;
        for ( size_t i = 0; i < batchSize; ++i ) {
            std::vector< uint8_t > data = randomByteVec( dataSize );
            libBLS::Ciphertext cipher =
                libBLS::ThresholdEncryption::encrypt( data, keys.commonPublic );

            // should be big enough to contain message and random secret
            BOOST_REQUIRE(
                cipher.getData().size() >= data.size() + libBLS::RANDOM_SECRET_SIZE_BYTES );
            ciphers1.push_back( cipher.keys[0] );  // we only ciphered using 1 public key, thus we
                                                   // have only 1 ciphered key
        }

        // should validate correctly
        auto validation = libBLS::ThresholdEncryption::validateEncryptionBatch( ciphers1 );
        auto validationParallel =
            libBLS::ThresholdEncryption::validateEncryptionBatchParallel( ciphers1 );
        BOOST_REQUIRE( validation == validationParallel );
        BOOST_REQUIRE(
            std::find( validation.begin(), validation.end(), false ) == validation.end() );

        // Faulty key
        auto rnd = rand_gen() % ciphers1.size();
        auto originalCipher = ciphers1[rnd];
        tamperCipheredKeyV( ciphers1[rnd] );
        auto validation2 = libBLS::ThresholdEncryption::validateEncryptionBatch( ciphers1 );
        auto validationParallel2 =
            libBLS::ThresholdEncryption::validateEncryptionBatchParallel( ciphers1 );
        BOOST_REQUIRE( validation2 == validationParallel2 );
        BOOST_REQUIRE( validation2[rnd] == false );

        ciphers1[rnd] = originalCipher;  // restore original

        // Faulty U
        rnd = rand_gen() % ciphers1.size();
        originalCipher = ciphers1[rnd];
        ciphers1[rnd].U = libBLS::algebra::G2Point::random();
        auto validation3 = libBLS::ThresholdEncryption::validateEncryptionBatch( ciphers1 );
        auto validationParallel3 =
            libBLS::ThresholdEncryption::validateEncryptionBatchParallel( ciphers1 );
        BOOST_REQUIRE( validation3 == validationParallel3 );
        BOOST_REQUIRE( validation3[rnd] == false );
        ciphers1[rnd] = originalCipher;  // restore original

        // Faulty W
        rnd = rand_gen() % ciphers1.size();
        originalCipher = ciphers1[rnd];
        ciphers1[rnd].W = libBLS::algebra::G1Point::random();
        auto validation4 = libBLS::ThresholdEncryption::validateEncryptionBatch( ciphers1 );
        auto validationParallel4 =
            libBLS::ThresholdEncryption::validateEncryptionBatchParallel( ciphers1 );
        BOOST_REQUIRE( validation4 == validationParallel4 );
        BOOST_REQUIRE( validation4[rnd] == false );
    }

    // Exceptions - empty input
    auto res = libBLS::ThresholdEncryption::validateEncryptionBatch(
        std::vector< libBLS::CipheredKey >() );
    BOOST_REQUIRE( res.size() == 0 );
    auto res2 = libBLS::ThresholdEncryption::validateEncryptionBatchParallel(
        std::vector< libBLS::CipheredKey >() );
    BOOST_REQUIRE( res2.size() == 0 );
}

BOOST_AUTO_TEST_CASE( PartialDecrypt ) {
    keys keys = generateKeys( 1, 1 );
    size_t dataSize = 100;
    for ( size_t i = 0; i < 20; ++i ) {
        libBLS::Ciphertext cipher = generateRandomCiphertext( dataSize, keys );
        // should not throw any exception
        for ( const auto& cipheredKey : cipher.getKeys() )
            libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[0] );
    }
}

BOOST_AUTO_TEST_CASE( ValidateDecryptionShare ) {
    size_t requiredSigners = 2;
    size_t totalSigners = 4;
    keys keys = generateKeys( requiredSigners, totalSigners );
    size_t dataSize = 100;
    libBLS::TEDecryptionShare decrShare( libBLS::algebra::G2Point::random(), 1 );
    libBLS::Ciphertext cipher;

    for ( size_t i = 0; i < 40; ++i ) {
        cipher = generateRandomCiphertext( dataSize, keys );
        for ( const auto& cipheredKey : cipher.getKeys() ) {
            decrShare =
                libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[0] );

            libBLS::TEDecryptionShare decrShare2 =
                libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[1] );

            // should not throw
            libBLS::ThresholdEncryption::validateDecryptionShare(
                cipheredKey, decrShare, keys.publicKeys[0] );
            libBLS::ThresholdEncryption::validateDecryptionShare(
                cipheredKey, decrShare2, keys.publicKeys[1] );
        }
    }

    libBLS::TEDecryptionShare original = decrShare;

    // Exceptions
    for ( size_t i = 0; i < 40; ++i ) {
        {
            // passed ciphered key has tampered data field
            exceptionOnTamperedCiphertextData< libBLS::ThresholdUtils::IsNotWellFormed >(
                [&keys, &original]( libBLS::Ciphertext& cipher ) {
                    for ( const auto& cipheredKey : cipher.getKeys() )
                        libBLS::ThresholdEncryption::validateDecryptionShare(
                            cipheredKey, original, keys.publicKeys[0] );
                },
                dataSize, keys );
        }
        {
            // passed ciphered key has tampered U field
            exceptionOnTamperedCiphertextU< libBLS::ThresholdUtils::IsNotWellFormed >(
                [&keys, &decrShare]( libBLS::Ciphertext& cipher ) {
                    for ( const auto& cipheredKey : cipher.getKeys() )
                        libBLS::ThresholdEncryption::validateDecryptionShare(
                            cipheredKey, decrShare, keys.publicKeys[0] );
                },
                dataSize, keys );
        }
        {
            // passed ciphered key has tampered W field
            exceptionOnTamperedCiphertextW< libBLS::ThresholdUtils::IsNotWellFormed >(
                [&keys, &decrShare]( libBLS::Ciphertext& cipher ) {
                    for ( const auto& cipheredKey : cipher.getKeys() )
                        libBLS::ThresholdEncryption::validateDecryptionShare(
                            cipheredKey, decrShare, keys.publicKeys[0] );
                },
                dataSize, keys );
        }
        // tampered TEDecryptionShare
        {
            // wrong decription share
            libBLS::TEDecryptionShare decrShare2( libBLS::algebra::G2Point::random(), 1 );
            for ( const auto& cipheredKey : cipher.getKeys() )
                BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateDecryptionShare(
                                         cipheredKey, decrShare2, keys.publicKeys[0] ),
                    libBLS::ThresholdUtils::IsNotWellFormed );
        }
        {
            // wrong te public key share should not pass pairing validation
            libBLS::TEPublicKeyShare pKeyShare(
                libBLS::algebra::G2Point::random(), 1, requiredSigners, totalSigners );
            for ( const auto& cipheredKey : cipher.getKeys() )
                BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateDecryptionShare(
                                         cipheredKey, original, pKeyShare ),
                    libBLS::ThresholdUtils::IsNotWellFormed );
        }
    }
}


std::pair< std::vector< bool >, std::vector< libBLS::TEDecryptionShare > >
randomTamperDecryptionShares( size_t totalSigners, libBLS::CipheredKey cipheredKey,
    std::vector< libBLS::TEPrivateKeyShare >& privKeys, bool skipTampering ) {
    std::vector< bool > tampered( totalSigners, false );
    std::vector< libBLS::TEDecryptionShare > shares;
    libBLS::TEDecryptionShare decrShare(
        libBLS::algebra::G2Point::random(), 1 );  // random init value - wil be replaced below

    // collect decryption shares
    for ( size_t j = 0; j < totalSigners; ++j ) {
        decrShare = libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, privKeys[j] );

        // allow tampering for all but the first 10 iterations
        if ( !skipTampering ) {
            // randomly decide which indices to tamper
            const auto rnd = rand_gen() % 10;
            if ( rnd < 3 ) {
                // tamper decryption share
                decrShare =
                    libBLS::TEDecryptionShare( libBLS::algebra::G2Point::random(), j + 1 );
                tampered[j] = true;
            }
        }
        shares.push_back( decrShare );
    }

    return std::make_pair( tampered, shares );
}


/**
 * Validate a batch of decryption shares for a given ciphered key and public keys.
 * First 10 iterations are not tampered, the rest have random shares tampered.
 * Randomly select which indices / decryptShares to tamper. Run N times.
 *
 * This tests the simple case where all shares from the (inner) batch
 * have the same cipheredKey.
 */
BOOST_AUTO_TEST_CASE( ValidateDecryptionSharesBatch ) {
    size_t requiredSigners = 15;
    size_t totalSigners = 22;
    keys keys = generateKeys( requiredSigners, totalSigners );
    size_t dataSize = 100;
    libBLS::TEDecryptionShare decrShare( libBLS::algebra::G2Point::random(), 1 );
    libBLS::Ciphertext cipher;

    for ( size_t i = 0; i < 40; ++i ) {
        cipher = generateRandomCiphertext( dataSize, keys );
        for ( const auto& cipheredKey : cipher.getKeys() ) {
            std::vector< libBLS::TEPublicKeyShare > pubKeys;
            std::vector< libBLS::TEPrivateKeyShare > privKeys;

            for ( size_t j = 0; j < totalSigners; ++j ) {
                privKeys.push_back( keys.secretKeys[j] );
                pubKeys.push_back( keys.publicKeys[j] );
            }

            auto [tampered, shares] =
                randomTamperDecryptionShares( totalSigners, cipheredKey, privKeys, i <= 10 );

            // batch validate
            std::vector< libBLS::CipheredKey > cipheredKeys = { cipheredKey };
            std::vector< bool > results =
                libBLS::ThresholdEncryption::validateDecryptionSharesBatch(
                    cipheredKeys, shares, pubKeys );

            for ( size_t j = 0; j < totalSigners; ++j ) {
                // only the ones not tampered should pass
                if ( tampered[j] ) {
                    BOOST_REQUIRE( !results[j] );
                } else {
                    BOOST_REQUIRE( results[j] );
                }
            }
        }
    }
}


/**
 * Validate a batch of batches of decryption shares.
 * 'Randomly' select which shares from which batches to tamper &
 * check that only those fail validation.
 */
BOOST_AUTO_TEST_CASE( ValidateDecryptionSharesMegaBatch ) {
    std::vector< size_t > numOfBatchesPerRunVec = { 0, 1, 10 };
    size_t requiredSigners = 15;
    size_t totalSigners = 22;
    keys keys = generateKeys( requiredSigners, totalSigners );
    size_t dataSize = 100;
    libBLS::TEDecryptionShare decrShare( libBLS::algebra::G2Point::random(), 1 );
    libBLS::Ciphertext cipher;

    // test different batch sizes - catch edge cases like 0, 1, and larger sizes
    for ( auto numOfBatchesPerRun : numOfBatchesPerRunVec ) {
        size_t totalNumShares = numOfBatchesPerRun * totalSigners;

        for ( size_t i = 0; i < 20; ++i ) {
            std::vector< bool > tampered( totalNumShares, false );
            std::vector< libBLS::CipheredKey > cipheredKeys;
            std::vector< libBLS::TEDecryptionShare > shares;
            std::vector< libBLS::TEPublicKeyShare > pubKeys;
            cipheredKeys.reserve( numOfBatchesPerRun );
            shares.reserve( totalNumShares );
            pubKeys.reserve( totalNumShares );

            for ( size_t j = 0; j < numOfBatchesPerRun; ++j ) {
                cipher = generateRandomCiphertext( dataSize, keys );
                cipheredKeys.emplace_back( cipher.getKeys()[0] );
                auto [tamperedCurrent, batchShares] = randomTamperDecryptionShares(
                    totalSigners, cipheredKeys[j], keys.secretKeys, ( i + j ) % 2 == 0 );

                for ( size_t k = 0; k < totalSigners; ++k ) {
                    shares.emplace_back( batchShares[k] );
                    pubKeys.emplace_back( keys.publicKeys[k] );
                    if ( tamperedCurrent[k] ) {
                        tampered[j * totalSigners + k] = true;
                    }
                }
            }

            if ( numOfBatchesPerRun == 0 ) {
                auto res = libBLS::ThresholdEncryption::validateDecryptionSharesBatch(
                    cipheredKeys, shares, pubKeys );
                auto res2 = libBLS::ThresholdEncryption::validateDecryptionSharesBatchParallel(
                    cipheredKeys, shares, pubKeys );
                BOOST_REQUIRE( res.size() == 0 );
                BOOST_REQUIRE( res == res2 );
            } else {
                std::vector< bool > results =
                    libBLS::ThresholdEncryption::validateDecryptionSharesBatch(
                        cipheredKeys, shares, pubKeys );

                std::vector< bool > resultsParallel =
                    libBLS::ThresholdEncryption::validateDecryptionSharesBatchParallel(
                        cipheredKeys, shares, pubKeys );

                for ( size_t j = 0; j < totalNumShares; ++j ) {
                    // only the ones not tampered should pass
                    if ( tampered[j] ) {
                        BOOST_REQUIRE( !results[j] );
                        BOOST_REQUIRE( !resultsParallel[j] );
                    } else {
                        BOOST_REQUIRE( results[j] );
                        BOOST_REQUIRE( resultsParallel[j] );
                    }
                }
            }
        }
    }
}


BOOST_AUTO_TEST_CASE( CombineShares ) {
    size_t requiredSigners = 7;
    size_t totalSigners = 10;
    size_t dataSize = 100;

    libBLS::TEDecryptSet alreadyMerged( requiredSigners, totalSigners );
    libBLS::TEDecryptSet notEnoughShares( requiredSigners, totalSigners );
    libBLS::TEDecryptSet readyToMerge( requiredSigners, totalSigners );

    libBLS::Ciphertext cipher;

    for ( size_t i = 0; i < 40; ++i ) {
        keys keys = generateKeys( requiredSigners, totalSigners );
        std::vector< uint8_t > data = randomByteVec( dataSize );
        cipher = libBLS::ThresholdEncryption::encrypt( data, keys.commonPublic );

        alreadyMerged = libBLS::TEDecryptSet( requiredSigners, totalSigners );
        readyToMerge = libBLS::TEDecryptSet( requiredSigners, totalSigners );
        notEnoughShares = libBLS::TEDecryptSet( requiredSigners, totalSigners );

        for ( const auto& cipheredKey : cipher.getKeys() ) {
            libBLS::ThresholdEncryption::validateEncryption( cipheredKey );

            for ( size_t j = 0; j < requiredSigners; ++j ) {
                libBLS::TEDecryptionShare decrShare =
                    libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[j] );
                libBLS::ThresholdEncryption::validateDecryptionShare(
                    cipheredKey, decrShare, keys.publicKeys[j] );
                alreadyMerged.addValidatedDecryptShare( decrShare );

                // only add the shares. Do not merge them - used for exception checking below
                readyToMerge.addValidatedDecryptShare( decrShare );

                // only add one share to notEnoughShares  - used for exception checking below
                if ( notEnoughShares.size() < requiredSigners - 1 ) {
                    notEnoughShares.addValidatedDecryptShare( decrShare );
                }
            }

            libBLS::AES256Key key_deciphered =
                libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, alreadyMerged );
            libBLS::ThresholdEncryption::validateCombinedDecryption(
                cipher, key_deciphered, keys.commonPublic );
            std::vector< uint8_t > decryptedData =
                libBLS::ThresholdEncryption::decrypt( cipher, key_deciphered );

            BOOST_REQUIRE( decryptedData == data );
        }
    }

    keys keys = generateKeys( requiredSigners, totalSigners );

    // tampered TEDecryptSet
    {
        for ( const auto& cipheredKey : cipher.getKeys() )
            // already merged set
            BOOST_REQUIRE_THROW(
                libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, alreadyMerged ),
                libBLS::ThresholdUtils::IsNotWellFormed );
    }
    {
        for ( const auto& cipheredKey : cipher.getKeys() )
            // not enough shares
            BOOST_REQUIRE_THROW(
                libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, notEnoughShares ),
                libBLS::ThresholdUtils::IsNotWellFormed );
    }
}

BOOST_AUTO_TEST_CASE( ValidateCombinedDecryptionAndDecrypt ) {
    size_t requiredSigners = 7;
    size_t totalSigners = 10;
    size_t dataSize = 100;

    // will all be replaced by last iteration of below for loop
    libBLS::TEDecryptSet decryptSet( requiredSigners, totalSigners );
    libBLS::Ciphertext cipher;
    libBLS::AES256Key keyDeciphered;
    keys keys = generateKeys( requiredSigners, totalSigners );

    // test normal correct behavior
    for ( size_t i = 0; i < 40; ++i ) {
        keys = generateKeys( requiredSigners, totalSigners );
        std::vector< uint8_t > data = randomByteVec( dataSize );
        cipher = libBLS::ThresholdEncryption::encrypt( data, keys.commonPublic );
        for ( const auto& cipheredKey : cipher.getKeys() ) {
            libBLS::ThresholdEncryption::validateEncryption( cipheredKey );

            decryptSet = libBLS::TEDecryptSet( requiredSigners, totalSigners );

            for ( size_t j = 0; j < requiredSigners; ++j ) {
                libBLS::TEDecryptionShare decrShare =
                    libBLS::ThresholdEncryption::partialDecrypt( cipheredKey, keys.secretKeys[j] );
                libBLS::ThresholdEncryption::validateDecryptionShare(
                    cipheredKey, decrShare, keys.publicKeys[j] );
                decryptSet.addValidatedDecryptShare( decrShare );
            }

            // validate both combined decryption and decryption
            keyDeciphered = libBLS::ThresholdEncryption::combineValidatedShares( cipheredKey, decryptSet );
            libBLS::ThresholdEncryption::validateCombinedDecryption(
                cipher, keyDeciphered, keys.commonPublic );
            std::vector< uint8_t > decryptedData =
                libBLS::ThresholdEncryption::decrypt( cipher, keyDeciphered );

            // validate validateAndDecrypt call
            std::vector< uint8_t > decryptedData2 = libBLS::ThresholdEncryption::validateAndDecrypt(
                cipher, keyDeciphered, keys.commonPublic );

            BOOST_REQUIRE( decryptedData == data );
            BOOST_REQUIRE( decryptedData2 == data );
        }
    }

    // Exceptions

    // validateCombinedDecryption
    {
        // tampered ciphertext data
        exceptionOnTamperedCiphertextData< std::runtime_error >(
            [&keyDeciphered, &keys]( libBLS::Ciphertext& cipher ) {
                libBLS::ThresholdEncryption::validateCombinedDecryption(
                    cipher, keyDeciphered, keys.commonPublic );
            },
            dataSize, keys );
    }
    {
        // tampered ciphertext U
        exceptionOnTamperedCiphertextU< std::runtime_error >(
            [&keyDeciphered, &keys]( libBLS::Ciphertext& cipher ) {
                libBLS::ThresholdEncryption::validateCombinedDecryption(
                    cipher, keyDeciphered, keys.commonPublic );
            },
            dataSize, keys );
    }
    {
        // tampered ciphertext W
        exceptionOnTamperedCiphertextW< std::runtime_error >(
            [&keyDeciphered, &keys]( libBLS::Ciphertext& cipher ) {
                libBLS::ThresholdEncryption::validateCombinedDecryption(
                    cipher, keyDeciphered, keys.commonPublic );
            },
            dataSize, keys );
    }
    {
        // passed public key is not the correct
        libBLS::TEPublicKey pkey = libBLS::TEPublicKey( libBLS::algebra::G2Point::random() );
        BOOST_REQUIRE_THROW(
            libBLS::ThresholdEncryption::validateCombinedDecryption( cipher, keyDeciphered, pkey ),
            libBLS::ThresholdUtils::IsNotWellFormed );
    }
    {
        // deciphered aes key is not correct
        libBLS::AES256Key keyDeciphered2;
        RAND_bytes( keyDeciphered2.data(), keyDeciphered2.size() );
        BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateCombinedDecryption(
                                 cipher, keyDeciphered2, keys.commonPublic ),
            std::runtime_error );
    }

    // decrypt
    {
        // passed ciphered key has tampered data
        exceptionOnTamperedCiphertextData< std::runtime_error >(
            [&keyDeciphered]( libBLS::Ciphertext& cipher ) {
                libBLS::ThresholdEncryption::decrypt( cipher, keyDeciphered );
            },
            dataSize, keys );
    }
    {
        // passed ciphered key has tampered U field
        exceptionOnTamperedCiphertextData< std::runtime_error >(
            [&keyDeciphered]( libBLS::Ciphertext& cipher ) {
                libBLS::ThresholdEncryption::decrypt( cipher, keyDeciphered );
            },
            dataSize, keys );
    }
    {
        // passed ciphered key has tampered W field
        exceptionOnTamperedCiphertextData< std::runtime_error >(
            [&keyDeciphered]( libBLS::Ciphertext& cipher ) {
                libBLS::ThresholdEncryption::decrypt( cipher, keyDeciphered );
            },
            dataSize, keys );
    }

    // validateAndDecrypt
    {
        // tampered ciphertext data
        exceptionOnTamperedCiphertextData< std::runtime_error >(
            [&keyDeciphered, &keys]( libBLS::Ciphertext& cipher ) {
                libBLS::ThresholdEncryption::validateAndDecrypt(
                    cipher, keyDeciphered, keys.commonPublic );
            },
            dataSize, keys );
    }
    {
        // tampered ciphertext U
        exceptionOnTamperedCiphertextU< std::runtime_error >(
            [&keyDeciphered, &keys]( libBLS::Ciphertext& cipher ) {
                libBLS::ThresholdEncryption::validateAndDecrypt(
                    cipher, keyDeciphered, keys.commonPublic );
            },
            dataSize, keys );
    }
    {
        // tampered ciphertext W
        exceptionOnTamperedCiphertextW< std::runtime_error >(
            [&keyDeciphered, &keys]( libBLS::Ciphertext& cipher ) {
                libBLS::ThresholdEncryption::validateAndDecrypt(
                    cipher, keyDeciphered, keys.commonPublic );
            },
            dataSize, keys );
    }
    {
        // ciphertext data is short - ciphertext should have been already validated before
        libBLS::Ciphertext cipher2 = generateRandomCiphertext( dataSize, keys );
        cipher2.data->resize( libBLS::RANDOM_SECRET_SIZE_BYTES );
        BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateAndDecrypt(
                                 cipher2, keyDeciphered, keys.commonPublic ),
            std::runtime_error );
    }
    {
        // passed public key is not the correct
        libBLS::TEPublicKey pkey = libBLS::TEPublicKey( libBLS::algebra::G2Point::random() );
        BOOST_REQUIRE_THROW(
            libBLS::ThresholdEncryption::validateAndDecrypt( cipher, keyDeciphered, pkey ),
            libBLS::ThresholdUtils::IsNotWellFormed );
    }
    {
        // deciphered aes key is not correct
        libBLS::AES256Key keyDeciphered2;
        RAND_bytes( keyDeciphered2.data(), keyDeciphered2.size() );
        // may return one of 2 exceptions in this case: runtime_exception or IsNotWellFormed
        BOOST_REQUIRE_THROW( libBLS::ThresholdEncryption::validateAndDecrypt(
                                 cipher, keyDeciphered2, keys.commonPublic ),
            std::exception );
    }
}

BOOST_AUTO_TEST_SUITE_END()
