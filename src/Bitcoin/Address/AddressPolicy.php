<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Bitcoin\Address;

enum AddressPolicy: string
{
    case P2PKH = 'p2pkh';
    case P2SH_P2WPKH = 'p2sh-p2wpkh';
    case P2WPKH = 'p2wpkh';
}
