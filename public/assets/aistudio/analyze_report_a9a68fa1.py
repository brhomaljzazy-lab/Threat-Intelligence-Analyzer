"""Run ThreatTag over the Akira report: extract candidate terms -> classify -> cross-check -> JSON/CSV."""
import re, json, csv, sys, warnings, collections
warnings.filterwarnings('ignore')
import numpy as np
from bs4 import BeautifulSoup
from threattag import ThreatTag

REPORT = sys.argv[1]; MODEL = sys.argv[2]; OUT = sys.argv[3]
model = ThreatTag(MODEL)

soup = BeautifulSoup(open(REPORT, encoding='utf-8', errors='ignore').read(), 'lxml')
for t in soup(['script', 'style']): t.decompose()
text = soup.get_text('\n', strip=True)

STOP = set("""The A An In On Of For And Or To With By As At From This That These Those It Its We Our Not No Yes
All Select Show More Refresh Loading Try Draft Summary Problem Method Outcome Background Scope Limits Limitations
Directly Observed Platform Mappings Established Static Properties Detections Key Finding Dropped Files Network Threat
Assessment Recommendations Remediation Plan Phase Actions Owner Timeframe Priority Action Why Source Type Grade Use
Timeline References Conclusion Likelihood Impact Scenario High Medium Low Critical Immediate Short Ongoing Red Orange
Compiled Verify Each Public Only Do Does Did Is Are Was Were Be Been If Either Several Some Any Every One Two Three""".split())

HASH = re.compile(r'\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b')
TID = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')
DOMAIN = re.compile(r'\b(?:[a-z0-9-]+\.)+(?:com|net|org|gov|io|microsoft|exe|dll|log|txt)\b', re.I)
FILE = re.compile(r'\b[\w.-]+\.(?:exe|dll|log|txt|akira|arika|ps1|bat)\b', re.I)
CAP = re.compile(r"\b(?:[A-Z][\w+#&./-]*(?:\s+(?:of|for|with|and|in|to)\s+|\s+)?){1,4}")
LOWER_TERMS = ["double extortion", "ransomware-as-a-service", "shadow copy", "credential theft", "lateral movement",
               "data exfiltration", "multi-factor authentication", "critical infrastructure", "initial access",
               "privilege escalation", "defense evasion", "command and control", "exfiltration", "persistence",
               "discovery", "inhibit system recovery", "data encrypted for impact", "service stop", "data destruction",
               "process injection", "hypervisor", "backup", "vpn", "edr"]

cands = collections.OrderedDict()
def add(t, kind, src=''):
    t = re.sub(r'\s+', ' ', t).strip(' .,:;()[]"\'')
    if 2 <= len(t) <= 60 and t.split()[0] not in STOP and t.lower() not in {s.lower() for s in STOP}:
        cands.setdefault(t, {'kind': kind, 'count': 0, 'src': src})['count'] += 1

for m in HASH.finditer(text): add(m.group(), 'hash')
for m in TID.finditer(text): add(m.group(), 'attack_id')
for m in FILE.finditer(text): add(m.group(), 'file')
for m in DOMAIN.finditer(text):
    if not FILE.fullmatch(m.group()): add(m.group(), 'domain')
for tag in soup.find_all(['code', 'strong', 'b', 'em']):
    t = tag.get_text(' ', strip=True)
    if len(t.split()) <= 5 and not re.match(r'^[\d≈$]', t) and not t.endswith('.'): add(t, 'markup')
# ATT&CK technique names from the report's own table (2nd column next to a T-ID)
attck_table = {}
for tr in soup.find_all('tr'):
    cells = [c.get_text(' ', strip=True) for c in tr.find_all(['td', 'th'])]
    if len(cells) >= 3 and TID.fullmatch(cells[0]):
        attck_table[cells[0]] = {'name': cells[1], 'status': cells[2]}
        add(cells[1].split(':')[-1].strip(), 'attack_name')
MONTHS = set('January February March April May June July August September October November December Jan Feb Mar Apr Jun Jul Aug Sep Sept Oct Nov Dec'.split())
ENTITY = re.compile(r"\b(?:[A-Z]{2,}[A-Za-z0-9+&/-]*|[A-Z][a-z]+[A-Z][A-Za-z0-9]+|[A-Z][a-z]+(?:\s[A-Z][a-z]+)*)\b")
sentence_starts = {m.end() for m in re.finditer(r'[.!?]\s+|\n', text)} | {0}
for m in ENTITY.finditer(text):
    w = m.group()
    if m.start() in sentence_starts and ' ' not in w and not re.search(r'[A-Z]{2,}|[a-z][A-Z]', w): continue
    if w.split()[0] in MONTHS or w.split()[0] in STOP or len(w) < 3: continue
    add(w, 'proper_noun')
low = text.lower()
for t in LOWER_TERMS:
    if t in low: add(t, 'concept')

terms = list(cands)
votes, conf = model.scores(terms)
score = votes + conf / (3 * (np.abs(conf).max(axis=1, keepdims=True) + 1e-9))
order = np.argsort(-score, axis=1)

rows = []
WEAK = {'SECTOR', 'TOOL', 'MALWARE', 'CON', 'GROUP'}   # classes with F1 < 0.7 in cross-validation
in_train = {t.lower() for t in model.train_terms}
for i, t in enumerate(terms):
    top, second = order[i][0], order[i][1]
    margin = float(score[i, top] - score[i, second])
    kind = cands[t]['kind']
    label = model.classes[top]; method = 'model'
    if kind == 'attack_id': label, method = 'TECHNIQUE', 'rule'
    elif kind in ('hash', 'domain', 'file'): label, method = 'IOC', 'rule'
    seen = t.lower() in in_train
    flag = ''
    if method == 'model':
        if not seen and (label in WEAK or margin < 0.5): flag = 'review'
        elif not seen: flag = 'check'
    rows.append(dict(term=t, label=label, runner_up=model.classes[second], margin=round(margin, 2), method=method,
                     in_training=seen, flag=flag, kind=kind, count=cands[t]['count']))

# cross-check ATT&CK table: does the model agree the technique names are TECHNIQUEs?
xcheck = []
for tid, v in attck_table.items():
    nm = v['name'].split(':')[-1].strip()
    lab = model.predict([nm])[0]
    xcheck.append(dict(id=tid, name=v['name'], status=v['status'], model_label=lab, agrees=(lab == 'TECHNIQUE')))

summary = collections.Counter(r['label'] for r in rows)
json.dump(dict(summary=summary, entities=rows, attack_crosscheck=xcheck, n_candidates=len(rows)),
          open(OUT + '.json', 'w'), indent=1)
with open(OUT + '.csv', 'w', newline='', encoding='utf-8') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
print(len(rows), 'candidates;', dict(summary))
print('ATT&CK cross-check:', [(x['id'], x['model_label']) for x in xcheck])
for r in rows[:0]: print(f"{r['term'][:44]:46}{r['label']:10}{r['runner_up']:10}{r['margin']:5}{r['method']:6}{r['flag']}")
