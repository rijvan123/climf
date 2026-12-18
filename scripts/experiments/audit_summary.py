# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
import json,glob,sys,os,pandas as pd
src,out=sys.argv[1],sys.argv[2]
rows=[]
for f in sorted(glob.glob(f'{src}/*_audit_seed*.json')):
    d=json.load(open(f)); s=os.path.basename(f).split('_')[0]; seed=int(f.split('seed')[1].split('.')[0])
    for r in (d['per_task'] if isinstance(d,dict) else d):
        rows.append(dict(stream=s,seed=seed,**{k:v for k,v in r.items() if not isinstance(v,(list,dict))}))
df=pd.DataFrame(rows); df.to_csv(f'{out}/ESM_TableS6_P1_audit_runs.csv',index=False)
cols=[c for c in ['unseen_to_known_family','unseen_to_known_conf90','ece_known','det_mcc','det_tpr','det_fpr'] if c in df]
g=df.groupby(['stream','task'])[cols].agg(['mean','std']).round(3); g.columns=['_'.join(c) for c in g.columns]
g['seeds']=df.groupby(['stream','task']).seed.nunique(); g.to_csv(f'{out}/ESM_TableS6_P1_audit.csv'); print(g.to_string())
