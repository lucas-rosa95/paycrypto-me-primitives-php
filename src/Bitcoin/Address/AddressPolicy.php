<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Bitcoin\Address;

final class AddressPolicy
{
    public const string P2PKH = 'p2pkh';
    public const string P2SH_P2WPKH = 'p2sh-p2wpkh';
    public const string P2WPKH = 'p2wpkh';

    /** @var list<string> */
    public const array ALL = [self::P2PKH, self::P2SH_P2WPKH, self::P2WPKH];

    private function __construct() {}
}
