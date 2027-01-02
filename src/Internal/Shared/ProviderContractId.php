<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

/**
 * @internal
 */
enum ProviderContractId: string
{
    case SHA256 = 'sha256';
    case RIPEMD160 = 'ripemd160';
    case HMAC_SHA512 = 'hmac-sha512';
    case SECP256K1_POINT_OPS = 'secp256k1-point-ops';
    case BASE58CHECK = 'base58check';
    case SEGWIT_V0_KEYHASH = 'segwit-v0-keyhash-encoder';
}
