# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
from climf.paths import WORK
# Writes the cover letter (.docx) for the IJMLC submission. Run: python3 -I make_cover_letter.py OUT.docx
import json, sys
from docx import Document
from docx.shared import Pt, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH

out = sys.argv[1]
R = {r['id']: r for r in json.load(open(f'{WORK}/paper_build/reviewers_openalex.json'))}

TITLE = ('A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discovery, '
         'Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis')

d = Document()
for s in d.sections:
    s.top_margin = s.bottom_margin = Cm(2.2); s.left_margin = s.right_margin = Cm(2.4)
st = d.styles['Normal']; st.font.name = 'Times New Roman'; st.font.size = Pt(11)
st.paragraph_format.space_after = Pt(6)

def p(text='', bold=False, align=None, after=None):
    para = d.add_paragraph()
    r = para.add_run(text); r.bold = bold
    if align: para.alignment = align
    if after is not None: para.paragraph_format.space_after = Pt(after)
    return para

for line in ['Rijvan Beg', 'Department of Computer Science and Engineering', 'SRM University-AP',
             'Amaravati-522240, Andhra Pradesh, India', 'Email: rijvan.beg@gmail.com',
             'GitHub: github.com/rijvan123']:
    p(line, after=0)
p('')
p('16 December 2026', after=10)
for line in ['Professor Xizhao Wang and Professor Daniel S. Yeung', 'Editors-in-Chief',
             'International Journal of Machine Learning and Cybernetics', 'Springer']:
    p(line, after=0)
p('')
p('Dear Professor Wang and Professor Yeung,')

para = d.add_paragraph()
para.add_run('I am pleased to submit the manuscript entitled ')
para.add_run(f'"{TITLE}"').italic = True
para.add_run(' for consideration as an original research article in the International Journal of Machine Learning and Cybernetics.')

p('The manuscript addresses a learning problem that sits at the centre of the journal\'s scope: a learner that must keep '
  'adapting in a changing, adversarial environment while controlling its own errors and taking feedback from a human. '
  'Malware arrives as a stream of new families and polymorphic variants, yet most learned detectors are trained once on a '
  'closed set of families. The proposed framework, CLIMF, closes the loop between continual learning, a drift-aware '
  'weighted conformal rejection rule with a stated false-alarm rate, and analyst confirmation under a fixed label budget, '
  'and turns its outputs into evidence that a forensic examiner can verify.')

p('The work makes three contributions.', after=2)
for k, t in [
    ('N1. ', 'A zero-day-aware continual learner replays synthetic latents of both known classes and earlier zero-day '
             'candidate clusters from a generative memory of about 1 MB and rejects unseen families with a density-ratio '
             'weighted conformal threshold, so that zero-day candidates are found, confirmed and learned within one loop.'),
    ('N2. ', 'A continual behaviour-profiling module learns variant-invariant representations with a variant-aware '
             'contrastive loss and decodes them into ATT&CK-level family profiles with a stability score and a '
             'permutation-tested drift alarm.'),
    ('N3. ', 'An evidence-timeline analyser fuses detections and event-log evidence into confidence-weighted, '
             'ATT&CK v20.1-ordered timelines with explicit flags for destroyed evidence, and records every input and '
             'verdict in a hash-chained ledger.')]:
    para = d.add_paragraph(style='List Bullet'); para.add_run(k).bold = True; para.add_run(t)
    para.paragraph_format.space_after = Pt(2)

p('The framework is evaluated on five public datasets (EMBER2024, WinMET, Splunk attack_data, Quo Vadis and Avast-CTU) '
  'with five seeds, paired tests and reproduced state-of-the-art baselines. The results are reported as measured, '
  'including where the method falls short: the false-rejection rate is held near its nominal level and profiles and '
  'timelines improve on the baselines, whereas the continual classifier remains less accurate than joint retraining and '
  'gradient-boosted trees. Code, task definitions and the data-provenance manifest will be released under the MIT licence.', after=6)

p('I confirm that this manuscript is original, has not been published elsewhere and is not under consideration by any '
  'other journal. It contains no live malware: only published features, recorded reports, logs and metadata were used. '
  'I have no competing interests to declare, and this work received no specific funding.')

p('Suggested reviewers', bold=True, after=2)
p('Each suggested reviewer is an author of work cited in the manuscript, is active in 2025-2026, and has no '
  'co-authorship or institutional connection with me.', after=4)
ORDER = [('A5072597369', 'University College London, UK',
          'Machine learning for malware detection under concept drift; time-aware evaluation and conformal rejection'),
         ('A5101896350', 'The University of Texas at El Paso, USA',
          'Continual learning for malware classification; generative and distribution-aware replay'),
         ('A5071380196', 'Victoria University of Wellington, New Zealand',
          'Learning from evolving data streams and concept drift'),
         ('A5068630039', 'University of Augsburg, Germany',
          'Digital forensics; timeline-based event reconstruction')]
tab = d.add_table(rows=1, cols=4); tab.style = 'Light Grid Accent 1'
for i, h in enumerate(['Name', 'Affiliation', 'Expertise', 'ORCID']):
    tab.rows[0].cells[i].text = h
for aid, aff, exp in ORDER:
    r = R[aid]; c = tab.add_row().cells
    c[0].text = r['name']; c[1].text = aff; c[2].text = exp
    c[3].text = (r['orcid'] or '').replace('https://orcid.org/', '')
for row in tab.rows:
    for c in row.cells:
        for para in c.paragraphs:
            for run in para.runs: run.font.size = Pt(9.5)
p('')
p('Thank you for considering this manuscript. I look forward to hearing from you.')
p('Yours sincerely,', after=14)
p('Rijvan Beg', after=0)
p('Corresponding author', after=0)

cp = d.core_properties
cp.author = 'Rijvan Beg'; cp.last_modified_by = 'Rijvan Beg'; cp.title = 'Cover letter'
cp.subject = TITLE; cp.comments = ''; cp.keywords = ''
d.save(out)
print('saved', out)
