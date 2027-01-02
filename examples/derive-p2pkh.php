<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use PayCryptoMe\Primitives\Bitcoin\Address\AddressPolicy;
use PayCryptoMe\Primitives\Bitcoin\Address\BitcoinNetwork;
use PayCryptoMe\Primitives\Bitcoin\Address\DerivePublicAddress;

$service = DerivePublicAddress::default();

$mainnetXpub = 'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';
$testnetTpub = 'tpubDDfL2NTwFPJYae4hLev6qSEJNWB7of1mJreoK32H1t96fLTbDXho74vzuSG56div6cLQHkNjiDpmz5AX1xYsRQeAmLHTjGkS16psNfh4WCC';

$mainnetResult = $service->derive(
    $mainnetXpub,
    [0, 0],
    BitcoinNetwork::MAINNET,
    AddressPolicy::P2PKH,
);

$testnetResult = $service->derive(
    $testnetTpub,
    [0, 0],
    BitcoinNetwork::TESTNET,
    AddressPolicy::P2PKH,
);

printf("mainnet %s [0, 0]: %s\n", $mainnetResult->policy->value, $mainnetResult->address);
printf("testnet %s [0, 0]: %s\n", $testnetResult->policy->value, $testnetResult->address);
