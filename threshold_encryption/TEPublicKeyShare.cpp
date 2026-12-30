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

@file TEPublicKey.h
@author Sveta Rogova
@date 2019
*/

#include <threshold_encryption/TEPublicKeyShare.h>
#include <tools/utils.h>

namespace libBLS {

TEPublicKeyShare::TEPublicKeyShare( const TEPrivateKeyShare& _pKey )
    : TEBase( _pKey.getRequiredSigners(), _pKey.getTotalSigners() ) {
    _pKey.validate();
    publicKey = _pKey.getPrivateKeyRaw() * algebra::G2Point::generator();
    signerIndex = _pKey.getSignerIndex();
}

TEPublicKeyShare::TEPublicKeyShare( const algebra::G2Point& _point, size_t _signerIndex,
    size_t _requiredSigners, size_t _totalSigners )
    : TEBase( _requiredSigners, _totalSigners ), publicKey( _point ), signerIndex( _signerIndex ) {
    if ( _signerIndex == 0 || _signerIndex > _totalSigners ) {
        throw ThresholdUtils::IncorrectInput( "Invalid signer index " +
                                              std::to_string( _signerIndex ) +
                                              ": must be between 1 and total signers" );
    }

    publicKey.validate();
}

TEPublicKeyShare::TEPublicKeyShare( const std::vector< uint8_t >& _bytes, size_t _signerIndex,
    size_t _requiredSigners, size_t _totalSigners )
    : TEBase( _requiredSigners, _totalSigners ), signerIndex( _signerIndex ) {
    if ( _signerIndex == 0 || _signerIndex > _totalSigners ) {
        throw ThresholdUtils::IncorrectInput( "Invalid signer index " +
                                              std::to_string( _signerIndex ) +
                                              ": must be between 1 and total signers" );
    }

    publicKey = algebra::G2Point::fromBytes( _bytes );
    publicKey.validate();
}

TEPublicKeyShare::TEPublicKeyShare(
    const std::array< uint8_t, algebra::G2Point::SIZE_BYTES >& bytes, size_t _signerIndex,
    size_t _requiredSigners, size_t _totalSigners )
    : TEBase( _requiredSigners, _totalSigners ), signerIndex( _signerIndex ) {
    if ( _signerIndex == 0 || _signerIndex > _totalSigners ) {
        throw ThresholdUtils::IncorrectInput( "Invalid signer index " +
                                              std::to_string( _signerIndex ) +
                                              ": must be between 1 and total signers" );
    }

    publicKey = algebra::G2Point::fromBytes( bytes );
    publicKey.validate();
}

std::vector< uint8_t > TEPublicKeyShare::toBytesVec() const {
    return publicKey.toByteVector();
}

std::array< uint8_t, algebra::G2Point::SIZE_BYTES > TEPublicKeyShare::toBytesArray() const {
    return publicKey.toByteArray();
}

const algebra::G2Point& TEPublicKeyShare::getPublicKeyRaw() const {
    return publicKey;
}

}  // namespace libBLS