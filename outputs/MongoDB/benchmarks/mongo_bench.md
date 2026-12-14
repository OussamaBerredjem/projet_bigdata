# MongoDB benchmark (200,000 documents, 5 repetitions)

| query | no index (s) | plan | with index (s) | plan | speedup |
|---|---:|---|---:|---|---:|
| q1_count_by_src_ip | 0.28593 | COLLSCAN | 0.12573 | IXSCAN | x2.3 |
| q2_malicious_in_time_range | 0.3261 | COLLSCAN | 0.01451 | IXSCAN | x22.5 |
| q3_count_by_dst_port | 0.24849 | COLLSCAN | 0.03286 | IXSCAN | x7.6 |
| q4_pair_src_dst | 0.21927 | COLLSCAN | 0.00311 | IXSCAN | x70.5 |
| q5_agg_top_talkers (temoin) | 0.38305 | n/a | 0.36838 | n/a | x1.0 |

| step | seconds |
|---|---:|
| load_without_index | 27.941 |
| create_indexes_after_load | 4.99 |
| load_with_indexes_already_created | 27.043 |
