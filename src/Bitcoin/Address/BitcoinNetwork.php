<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Bitcoin\Address;

enum BitcoinNetwork: string
{
    case MAINNET = 'mainnet';
    case TESTNET = 'testnet';
}
