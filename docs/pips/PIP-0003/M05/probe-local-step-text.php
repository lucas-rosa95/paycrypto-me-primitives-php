<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();

$examples = [
    // Expected outcome at the selected authoring entry.
    ['ordinary', 'Left-2', true],
    ['Portuguese', 'revisão', true],
    ['decomposed', "revisa\u{0303}o", false],
    ['Czech', 'krokŠ', true],
    ['Greek', 'βήμα', false],
    ['Cyrillic-lookalike', "p\u{0430}ir", false],
    ['zero-width-space', "le\u{200B}ft", false],
    ['bidi-override', "le\u{202E}ft", false],
    ['line-feed', "left\nend", false],
    ['slash', 'left/right', false],
    ['emoji', 'left🔑', false],
    ['multiply', 'left×end', false],
    ['invalid-UTF8', "\xFF", false],
];
$index = array_search('pair', array_column($selected, 'id'), true);
foreach ($examples as [$label, $id, $expected]) {
    $draft = $selected;
    $draft[$index]['steps'][0]['id'] = $id;
    $draft[$index]['outputs'][0]['first']['step'] = $id;
    $targets = $pairTargets;
    $targets[0]['at'][0] = $id;
    if (!$expected) {
        rejects($label, 'invalid-identifier', static fn () =>
            admitSelected($draft, 'pair', ['targets' => $targets], 'synthetic', 'text'));
    } else {
        $plan = admitSelected($draft, 'pair', ['targets' => $targets], 'synthetic', 'text');
        demand($plan['nodes'][0]['at'][0] === $id, "changed-bytes-$label");
    }
}
// A valid declaration cannot mask a malformed reference.
$bad = $selected;
$bad[$index]['outputs'][0]['first']['step'] = "revisa\u{0303}o";
rejects('invalid-output-step', 'invalid-identifier', static fn () =>
    admitSelected($bad, 'pair', ['targets' => $pairTargets], 'synthetic', 'text'));
echo PHP_VERSION, ": identifier route controls passed\n";
