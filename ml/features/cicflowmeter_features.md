# CICFlowMeter features used by the detector

Flow Duration, Tot Fwd Pkts, Tot Bwd Pkts, TotLen Fwd Pkts, TotLen Bwd Pkts, Fwd Pkt Len Max/Min/Mean/Std,
Bwd Pkt Len Max/Min/Mean/Std, Flow Byts/s, Flow Pkts/s, Flow IAT Mean/Std/Max/Min, Fwd IAT Tot/Mean/Std/Max/Min,
Bwd IAT Tot/Mean/Std/Max/Min, Fwd PSH Flags, Bwd PSH Flags, Fwd URG Flags, Bwd URG Flags, Fwd Header Len,
Bwd Header Len, Fwd Pkts/s, Bwd Pkts/s, Pkt Len Min/Max/Mean/Std/Var, FIN/SYN/RST/PSH/ACK/URG/CWE/ECE Flag Cnt,
Down/Up Ratio, Pkt Size Avg, Fwd Seg Size Avg, Bwd Seg Size Avg, Fwd Byts/b Avg, Fwd Pkts/b Avg, Fwd Blk Rate Avg,
Bwd Byts/b Avg, Bwd Pkts/b Avg, Bwd Blk Rate Avg, Subflow Fwd Pkts, Subflow Fwd Byts, Subflow Bwd Pkts,
Subflow Bwd Byts, Init Fwd Win Byts, Init Bwd Win Byts, Fwd Act Data Pkts, Fwd Seg Size Min,
Active Mean/Std/Max/Min, Idle Mean/Std/Max/Min.

Dropped before training (leakage / identifiers): Flow ID, Src IP, Src Port, Dst IP, Timestamp, Label.

Left out by default as shortcut features of the dataset (`ml/prepare_dataset.py`, `EXCLUDED_FEATURES`;
`--keep-shortcuts` keeps them): Dst Port, Fwd Seg Size Min, Init Fwd Win Byts, Init Bwd Win Byts,
Fwd Header Len, Bwd Header Len. See `docs/evaluation.md`.
