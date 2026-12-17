import json, re, html, sys, collections
SRC, OUTJSON, DEST = sys.argv[1:4]
d = json.load(open(OUTJSON)); h = open(SRC, encoding='utf-8').read()
E = html.escape
GENERIC = set(w.lower() for w in """Report Team Software Security Operations Infrastructure Users USER Desktop Enterprise Remove Guide IDs INFO PDF CSV
UTC GUI EXE Networking Sample Proceeds Contents Creation File Visible Automated Defenders Behaviors Indicators Stage Everything Data
Executive Affiliates Contacting Ransom Teams Late September Layer Navigator Observed Hypervisor backup Sigma CLEAR Windows Compiler""".split())
BAD_WORDS = re.compile(r'\b(Layer|Observed|Only|Every|Rebooting|Trade|Command|Inconclusive|Compiler|Around|not executed|Late)\b')
seen, rows = set(), []
for r in d['entities']:
    t = r['term']; k = t.lower()
    if r['method'] != 'model' or k in seen or k in GENERIC or len(t.split()) > 4 or BAD_WORDS.search(t) or re.search(r'\d{4}|\\', t): continue
    seen.add(k); rows.append(r)
rows.sort(key=lambda r: (r['label'], r['term'].lower()))
rule = collections.Counter(r['label'] for r in d['entities'] if r['method'] == 'rule')
cls = collections.Counter(r['label'] for r in rows)
BADGE = {'review': ('var(--alert)', 'var(--alert-soft)', 'review'), 'check': ('var(--amber)', 'var(--amber-soft)', 'spot-check'), '': ('var(--teal)', 'var(--teal-soft)', 'consistent')}
def badge(f):
    c, bg, txt = BADGE[f]; return f'<span style="color:{c};background:{bg};padding:2px 8px;border-radius:99px;font-size:12px;white-space:nowrap">{txt}</span>'
xr = ''.join(f"<tr><td><code>{E(x['id'])}</code></td><td>{E(x['name'])}</td><td>{E(x['status'])}</td><td>{E(x['model_label'])}</td>"
             f"<td>{'<span style=\"color:var(--teal)\">agrees</span>' if x['agrees'] else '<b style=\"color:var(--alert)\">disagrees: check</b>'}</td></tr>" for x in d['attack_crosscheck'])
er = ''.join(f"<tr><td>{E(r['term'])}</td><td><b>{r['label']}</b></td><td>{r['runner_up']}</td><td>{'in training set' if r['in_training'] else 'unseen term'}</td><td>{badge(r['flag'])}</td></tr>" for r in rows)
sect = f'''<section id="ai"><div class="wrap">
<h2>AI cross-check: ThreatTag entity classifier</h2>
<p>This section links the report to a small machine-learning model (<code>threattag_model</code>) that labels a security term as one of nine types: TECHNIQUE, TACTIC, MALWARE, TOOL, GROUP, ORG, LOC, SECTOR or CON (concept). It is used as a <b>second reader</b> for the report, not as a source of facts. Every label below is a suggestion for the analyst to confirm.</p>
<div class="box"><h3>How it works</h3>Candidate terms are pulled from the report text (ATT&amp;CK names, bold or code terms, proper nouns, concept phrases). Hashes, file names, domains and ATT&amp;CK IDs are tagged by fixed rules, because a text model cannot judge them. Everything else goes through the model: TF-IDF over 2 to 4 character n-grams, then a linear SVM (one-vs-one). The model was rebuilt from its JSON export and matches the saved model's labels on 2,503 of 2,505 training terms.</div>
<div class="box r" style="margin-top:12px"><h3>Known limits</h3>5-fold cross-validation on the 2,505 training terms gives about 83% accuracy but a macro F1 of only 0.64. TECHNIQUE is 62% of the training data, so unfamiliar names often fall back to TECHNIQUE. SECTOR (F1 0.29), TOOL (0.53) and MALWARE (0.57) are weak. Single-word names such as Akira, Huntress or VPN are frequently mislabelled. The model sees one term at a time, with no sentence context.</div>
<h3 style="margin-top:30px">Check 1: ATT&amp;CK table</h3>
<p>The model reads each technique name from the report's ATT&amp;CK table. A disagreement is a prompt to re-check the entry.</p>
<div class="scroll"><table><tr><th>ID</th><th>Name</th><th>Report status</th><th>Model label</th><th>Result</th></tr>{xr}</table></div>
<p class="note">T1485 Data Destruction is labelled TACTIC by the model. In MITRE ATT&amp;CK it is a technique (tactic: Impact), so the report's table is right and the model is wrong here. The same row is also the one the open items already flag as missing from the Navigator layer.</p>
<h3 style="margin-top:30px">Check 2: entities found in the report</h3>
<p>Rule-tagged: {rule.get('IOC',0)} IOC strings (hashes, file names, domains) and {rule.get('TECHNIQUE',0)} ATT&amp;CK IDs. Model-tagged: {len(rows)} terms ({', '.join(f'{k} {v}' for k,v in cls.most_common())}). <i>Unseen term</i> means the model never saw it in training, so its label is a guess from spelling alone.</p>
<div class="scroll" style="max-height:460px;overflow:auto"><table><tr><th>Term</th><th>Model label</th><th>Runner-up</th><th>Training</th><th>Reviewer action</th></tr>{er}</table></div>
<p class="note">Expected corrections: Akira and Megazord are ransomware families (MALWARE), Huntress and CISA are organizations, Windows and VMware ESXi are platforms, and VPN and MFA are concepts. Where the model disagrees, the report's wording stands.</p>
<h3 style="margin-top:30px">What the model adds to this project</h3>
<ul style="max-width:44em;font:400 15px/1.6 var(--sans);padding-left:20px">
<li>A repeatable way to tag every new advisory or sample report with the same entity types, ready to feed a claim log or IOC sheet.</li>
<li>An independent check on the ATT&amp;CK table that caught one label to verify.</li>
<li>A measured error rate for the report to cite, so AI output is shown as assistive and reviewed.</li>
</ul>
</div></section>

'''
h = h.replace('<section id="gaps">', sect + '<section id="gaps">', 1)
m = re.search(r'<a[^>]*href="#gaps"[^>]*>.*?</a>', h)
if m: h = h.replace(m.group(), f'<a href="#ai">AI check</a>' + m.group(), 1)
open(DEST, 'w', encoding='utf-8').write(h)
print(len(rows), 'rows;', 'nav link added' if m else 'nav link NOT found')
