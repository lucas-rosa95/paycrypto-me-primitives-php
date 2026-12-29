<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Provider\BitcoinProviders;

final class SpyProviders
{
    private function __construct() {}

    public static function lightweightDoubles(): BitcoinProviders
    {
        return BitcoinProviders::explicit(
            new SpySha256(),
            new SpyRipemd160(),
            new SpyHmacSha512(),
            new SpySecp256k1(),
            new SpyBase58Check(),
        );
    }
}
