<?php
declare(strict_types=1);

namespace M05C2Lab;

ob_start();
require __DIR__ . '/probe-integrated-admission.php';
ob_end_clean();

// Admission candidates only. The selected entry retains its current contract.
$ascii = '/\A[A-Za-z][A-Za-z0-9_-]*\z/';
$latin = '/\A[A-Za-zÀ-ÖØ-öø-ÿ][A-Za-zÀ-ÖØ-öø-ÿ0-9_-]*\z/u';
$examples = [
    // label, bytes, expected ASCII / Latin / unrestricted nonempty UTF-8 matches
    ['ordinary', 'Left-2', '111'],
    ['Portuguese', 'revisão', '011'],
    ['decomposed', "revisa\u{0303}o", '001'],
    ['Czech', 'krokŠ', '001'],
    ['Greek', 'βήμα', '001'],
    ['Cyrillic-lookalike', "p\u{0430}ir", '001'],
    ['zero-width-space', "le\u{200B}ft", '001'],
    ['bidi-override', "le\u{202E}ft", '001'],
    ['line-feed', "left\nend", '001'],
    ['slash', 'left/right', '001'],
    ['emoji', 'left🔑', '001'],
    ['multiply', 'left×end', '001'],
    ['invalid-UTF8', "\xFF", '000'],
];
$index = array_search('pair', array_column($selected, 'id'), true);
foreach ($examples as [$label, $id, $expected]) {
    $actual = '';
    foreach ([$ascii, $latin, '/\A.+\z/us'] as $pattern) {
        $actual .= preg_match($pattern, $id) === 1 ? '1' : '0';
    }
    demand($expected === $actual, "profile-$label");
    $draft = $selected;
    $draft[$index]['steps'][0]['id'] = $id;
    $draft[$index]['outputs'][0]['first']['step'] = $id;
    $targets = $pairTargets;
    $targets[0]['at'][0] = $id;
    if ($label === 'invalid-UTF8') {
        rejects($label, 'invalid-occurrence-path', static fn () =>
            admitSelected($draft, 'pair', ['targets' => $targets], 'synthetic', 'text'));
    } else {
        $plan = admitSelected($draft, 'pair', ['targets' => $targets], 'synthetic', 'text');
        demand($plan['nodes'][0]['at'][0] === $id, "changed-bytes-$label");
    }
}
// Identical-looking names can select distinct siblings in the same scope today.
foreach (['revisão', "revisa\u{0303}o"] as $i => $id) {
    $draft[$index]['steps'][$i]['id'] = $id;
    $export = $i === 0 ? 'first' : 'second';
    $draft[$index]['outputs'][$i][$export]['step'] = $id;
    $targets[$i]['at'][0] = $id;
}
$plan = admitSelected($draft, 'pair', ['targets' => $targets], 'synthetic', 'text');
demand(array_column($plan['nodes'], 'capability') === ['make-result', 'second-result-fixture']
    && $plan['nodes'][0]['at'] !== $plan['nodes'][1]['at'], 'distinct-spellings');
echo PHP_VERSION, ": 13 profile and route examples plus sibling identity passed\n";
