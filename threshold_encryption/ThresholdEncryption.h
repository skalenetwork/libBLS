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
  along with libBLS.  If not, see <https://www.gnu.org/licenses/>.

  @file ThresholdEncryption.h
  @author Sidnei Teixeira
  @date 2025
*/

#ifndef LIBBLS_THRESHOLDENCRYPTION_H
#define LIBBLS_THRESHOLDENCRYPTION_H

#include "AesGcmCipher.h"
#include "TEDecryptSet.h"
#include "TEPrivateKeyShare.h"
#include "TEPublicKeyShare.h"
#include "threshold_encryption.h"
#include <tools/utils.h>
#include <cstddef>
#include <optional>

namespace libBLS {

/**
 * @brief Contains all algorthimtic logic for threshold encryption
 * The order of the below function declarations follow the algorithm's natural order
 *
 * @note TEncryption of the actual message is made using an AES key. This key is encrypted using
 * threshold encryption. When this key is decrypted, the original message can be decrypted using the
 * AES key.
 */
class ThresholdEncryption {
public:
    static std::vector< uint8_t > mockupEncrypt( const std::vector< uint8_t >& _message );
    static std::vector< uint8_t > mockupDecrypt( const std::vector< uint8_t >& _encryptedData );

    /**
     * @brief Encrypts a message using threshold encryption.
     * This function generates a random AES key, and encrypts the message using this key.
     * This AES key is then encrypted using the common public key from threshold encryption.
     *
     * @param _message The message to be encrypted
     * @param _commonPublic The common public key used for encryption.
     * Public key is validated on constructor. Thus it is assumed to be always valid.
     * @param _metaData Encryption version and optional associated data. If omitted, the latest
     * version is used, which readers on older library versions cannot decrypt.
     * @return Ciphertext - Struct containing TE(AESKey) and AESKey(message)
     */
    static Ciphertext encrypt( const std::vector< uint8_t >& _message,
        const TEPublicKey& _commonPublic,
        const EncryptMetaData& _metaData = EncryptMetaData( LATEST_ENCRYPTION_VERSION ) );

    static Ciphertext encrypt( const std::vector< uint8_t >& _message,
        const std::vector< TEPublicKey >& _commonPublic,
        const EncryptMetaData& _metaData = EncryptMetaData( LATEST_ENCRYPTION_VERSION ) );

    /**
     * @brief Encrypts a message deterministically using threshold encryption.
     * The supplied seed deterministically derives the AES key, threshold scalar, and ciphertext.
     *
     * @param _message The message to be encrypted
     * @param _commonPublic The common public key used for encryption.
     * @param _seed The seed used for deterministic key and scalar derivation.
     * @param _metaData Encryption version and optional associated data. Always required: the same
     * inputs give different bytes in different versions, so all callers must agree on it.
     * @return Ciphertext - Struct containing TE(AESKey) and AESKey(message)
     */
    static Ciphertext encryptDeterministic( const std::vector< uint8_t >& _message,
        const TEPublicKey& _commonPublic, const Seed256& _seed, const EncryptMetaData& _metaData );

    static Ciphertext encryptDeterministic( const std::vector< uint8_t >& _message,
        const std::vector< TEPublicKey >& _commonPublic, const Seed256& _seed,
        const EncryptMetaData& _metaData );

    /**
     * @brief Validates the TE ciphered key. Single threaded.
     *
     * @param _cipheredKey The encrypted AESKey used to encrypt the message held by Ciphertext
     * struct
     * @param _associatedDataTE Optional associated data used during encryption
     * @throws Exceptions in case validation fails
     */
    static void validateEncryption( const CipheredKey& _cipheredKey,
        const std::vector< uint8_t >* _associatedDataTE = nullptr );

    /**
     * @brief Validates a batch of TE ciphered keys. Same as above, but more performant
     * @param _ciphertexts Vector of encrypted AESKeys used to encrypt the message held by
     * Ciphertext struct
     * @param _associatedDataTE Optional vector of associated data. Supports partial AAD:
     * if size < ciphertexts size, first N AADs apply to first N ciphertexts, remaining
     * ciphertexts are validated without AAD. Empty AAD entries are treated as no AAD.
     * @return Vec of bools, each idx specifying if it was successfully validated or not.
     * Each idx corresponds to the same idx on _ciphertexts.
     */
    static std::vector< bool > validateEncryptionBatch(
        const std::vector< CipheredKey >& _ciphertexts,
        const std::vector< std::vector< uint8_t > >* _associatedDataTE = nullptr );

    /**
     * @brief Validates a batch of TE ciphered keys in parallel. Same as above, but multi-threaded
     * @param _ciphertexts Vector of encrypted AESKeys used to encrypt the message held by
     * Ciphertext struct
     * @param _associatedDataTE Optional vector of associated data. Supports partial AAD:
     * if size < ciphertexts size, first N AADs apply to first N ciphertexts, remaining
     * ciphertexts are validated without AAD. Empty AAD entries are treated as no AAD.
     * @return Vec of bools, each idx specifying if it was successfully validated or not
     */
    static std::vector< bool > validateEncryptionBatchParallel(
        const std::vector< CipheredKey >& _ciphertexts,
        const std::vector< std::vector< uint8_t > >* _associatedDataTE = nullptr );

    /**
     * @brief Generates a decryption share for the given ciphered key
     * @note Assumes ciphertext has already been validated via `validateEncryption` call, and that
     * private key share is also valid.
     * @param _cipheredKey The encrypted AESKey used to encrypt the message held by Ciphertext
     * struct
     * @param _pkeyShare The private key share
     * @return TEDecryptionShare - The partial decryption share
     */
    static TEDecryptionShare partialDecrypt(
        const CipheredKey& _cipheredKey, const TEPrivateKeyShare& _pkeyShare );

    /**
     * @brief Validates a decryption share
     *
     * @param _cipheredKey The encrypted AESKey used to encrypt the message held by Ciphertext
     * struct
     * @param decryption_share The decryption share
     * @param _associatedDataTE Optional TE AAD used during encryption
     * @throws Exception if the decryption share is not valid
     */
    static void validateDecryptionShare( const CipheredKey& _cipheredKey,
        const TEDecryptionShare& _decryptionShare, const TEPublicKeyShare& _publicKey,
        const std::vector< uint8_t >* _associatedDataTE = nullptr );


    /**
     * @brief Validates a batch of decryption shares
     *
     * @param _cipheredKeys Vector of encrypted AESKeys used to encrypt the message held by
     * Ciphertext struct. Assumed to have been already validated via `validateEncryption` call.
     * There should be only 1 `CipheredKey` per each N `TEDecryptionShare` and `TEPublicKeyShare`.
     * Meaning, if there are 5 `CipheredKeys`, there should be 5 * N `TEDecryptionShare` and
     * `TEPublicKeyShare` each.
     * @param _decryptionShares Vector of decryption shares. Must be same size as _publicKeys.
     * @param _publicKeys Vector of public keys corresponding to the decryption shares.
     * @param _associatedDataTE Optional vector of associated data. Supports partial AAD:
     * if size < ciphertexts size, first N AADs apply to first N ciphertexts, remaining
     * ciphertexts are validated without AAD. Empty AAD entries are treated as no AAD.
     * @return Vec of bools, each idx specifying if it was successfully validated or not.
     * Each idx corresponds to the same idx on _decryptionShares and _publicKeys.
     */
    static std::vector< bool > validateDecryptionSharesBatch(
        const std::vector< CipheredKey >& _cipheredKeys,
        const std::vector< TEDecryptionShare >& _decryptionShares,
        const std::vector< TEPublicKeyShare >& _publicKeys,
        const std::vector< std::vector< uint8_t > >* _associatedDataTE = nullptr );

    /**
     * @brief Validates a batch of decryption shares in parallel - same as above, but multi-threaded
     */
    static std::vector< bool > validateDecryptionSharesBatchParallel(
        const std::vector< CipheredKey >& _cipherTexts,
        const std::vector< TEDecryptionShare >& _decryptionShares,
        const std::vector< TEPublicKeyShare >& _publicKeys,
        const std::vector< std::vector< uint8_t > >* _associatedDataTE = nullptr );

    /**
     * @brief Combines a threshold-sized subset of decryption shares to reconstruct the original AES
     * key.
     *
     * @param _cipheredKey The encrypted AESKey used to encrypt the message held by Ciphertext
     * struct
     * @param _decryptionSet The decryption set containing the decryption shares
     * @return The deciphered AES key in byte array
     * @throws In case ciphertext is corrupted, or decription set is not ready to be merged
     * @note Shares must be validated before insertion into the set. This method
     * intentionally does not perform per-share pairing checks; callers collecting
     * multiple shares should use validateDecryptionSharesBatch(Parallel) and add
     * only entries whose corresponding result is true. A corrupted share is not
     * rejected here and produces an incorrect key.
     */
    static AES256Key combineValidatedShares(
        const CipheredKey& _cipheredKey, TEDecryptSet& _decryptionSet );

    static std::vector< std::optional< AES256Key > > combineValidatedSharesBatch(
        std::vector< CipheredKey >& _cipheredKeys, std::vector< TEDecryptSet >& _decryptionSets );

    /**
     * @brief Combines decryption shares to reconstruct the original AES keys for a batch of
     * ciphered keys. Same as above, but runs in parallel for multiple ciphered keys.
     * @return Vec of optional AES256Key, each idx specifying the reconstructed key. If the
     * decryption set was not successfully merged due to some reason, the optional will be empty.
     */
    static std::vector< std::optional< AES256Key > > combineValidatedSharesBatchParallel(
        std::vector< CipheredKey >& _cipheredKeys, std::vector< TEDecryptSet >& _decryptionSets );

    /**
     * @brief Validates if the generated AES key from merging the shares is correct against
     * the original ciphertext (contains both encrypted AESKey and encrypted data).
     *
     * @param _ciphertext The encrypted message
     * @param _aesKey The decrypted AESKey from merging all the shares
     * @param _publicKey The public key used for threshold encryption
     * @throws IncorrectInput If the cyphertext is too short
     * @throws IsNotWellFormed If the validation fails
     * @throws runtime_exception If the decryption using the AES fails (should only happen if the
     * key is tampered)
     */
    static void validateCombinedDecryption( const Ciphertext& _ciphertext, const AES256Key& _aesKey,
        const TEPublicKey& _publicKey,
        const std::optional< std::vector< uint8_t > >& _associatedData = std::nullopt );

    static std::vector< bool > validateCombinedDecryptionBatch(
        const std::vector< Ciphertext >& _ciphertexts, const std::vector< AES256Key >& _aesKeys,
        const TEPublicKey& _publicKey );

    /**
     * @brief Validates a batch of combined decryptions. Same as above, but uses multiple threads
     * for better performance.
     * @return Vec of bools, each idx specifying if it was successfully validated or not.
     */
    static std::vector< bool > validateCombinedDecryptionBatchParallel(
        const std::vector< Ciphertext >& _ciphertexts, const std::vector< AES256Key >& _aesKeys,
        const TEPublicKey& _publicKey );

    /**
     * @brief Decrypts a message using the AES key
     *
     * @param cyphertext The encrypted message
     * @param aesKey The AES key
     * @param associatedData The associated data used for encryption
     * @return std::vector<uint8_t> The decrypted message apart from the random secret
     */
    static std::vector< uint8_t > decrypt( const Ciphertext& _ciphertext, const AES256Key& _aesKey,
        const std::optional< std::vector< uint8_t > >& _associatedData = std::nullopt );

    /**
     * @brief Validates the cyphertext and decrypts the message
     * Same as calling `validateCombinedDecryption` and `decrypt` in sequence,
     * but avoids deciphering twice - more performant alternative
     */
    static std::vector< uint8_t > validateAndDecrypt( const Ciphertext& _ciphertext,
        const AES256Key& _aesKey, const TEPublicKey& _publicKey,
        const std::optional< std::vector< uint8_t > >& _associatedData = std::nullopt );

    /**
     * @brief validates _aesKey against the one stored in _cyphertext
     */
    static void validateDecipheredMessage( const std::vector< uint8_t >& _decipheredMessage,
        const Ciphertext& _ciphertext, const AES256Key& _aesKey, const TEPublicKey& _publicKey );

private:
    static std::string bytesToHexaString( const std::vector< uint8_t >& bytes ) {
        std::stringstream ss;
        for ( auto byte : bytes ) {
            ss << std::setw( 2 ) << std::setfill( '0' ) << std::hex << ( int ) byte;
        }
        return ss.str();
    }

    static inline RandSecret extractRandomSecretFromMessage(
        const std::vector< uint8_t >& _message ) {
        size_t msgLength = _message.size();

        if ( msgLength < RANDOM_SECRET_SIZE_BYTES ) {
            throw ThresholdUtils::IncorrectInput( "Message is too short" );
        }

        RandSecret randSecret;
        std::copy_n( _message.end() - RANDOM_SECRET_SIZE_BYTES, RANDOM_SECRET_SIZE_BYTES,
            randSecret.begin() );

        return randSecret;
    }

    /**
     * @brief Deciphers the AES key and validates the message
     * Checks for deciphered message length
     *
     * Helper function
     */
    static std::vector< uint8_t > decipherAESAndValidate( const Ciphertext& _ciphertext,
        const AES256Key& key,
        const std::optional< std::vector< uint8_t > >& _associatedData = std::nullopt );
};

}  // namespace libBLS

#endif  // LIBBLS_THRESHOLDENCRYPTION_H
