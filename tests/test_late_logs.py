"""Feeds rule D06 made-up logs, because real late logs cannot be ordered. Changes nothing in Azure.

Each group: (minutes since the read, minutes since the log arrived, number of reads)
"""
import sys,glob,yaml; sys.path.insert(0,"scripts")
from check_rules import kql
q=yaml.safe_load(open(glob.glob("detections/D06*")[0],encoding="utf-8"))["query"].replace("ingestion_time()","Ing")
def t(name,groups,want):
    rows=" union ".join(f"(range i from 1 to {n} step 1 | extend TimeGenerated=now()-{r}m-i*1s, Ing=now()-{a}m)" for r,a,n in groups).replace(" union ",", ") 
    fake=f"let AZKVAuditLogs = union {rows} | extend OperationName='SecretGet', HttpStatusCode=200, Identity=dynamic({{'claim':{{'upn':'x'}}}}), CallerIpAddress='1.1.1.1', _ResourceId='v';\n"
    got=len(kql(fake+q)); print("ok " if got==want else "BAD",name,got)
t("15 reads, normal delay",[(8,2,15)],1); t("15 reads, logs 30 min late",[(32,2,15)],1); t("5 reads",[(8,2,5)],0)
t("same burst one check later",[(13,7,15)],0); t("15 old + 2 new",[(13,7,15),(8,2,2)],0); t("6 old + 6 new",[(13,7,6),(8,2,6)],1); t("15 reads over 2 separate half hours",[(45,40,8),(8,2,7)],0)
