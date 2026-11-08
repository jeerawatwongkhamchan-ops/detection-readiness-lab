# Sensitive Registry handle-request scenarios

All27 events are synthetic. Labels independently specify whether a request requires unauthorized-access investigation. A positive does not claim access was granted or used. Both audit success/failure requests are in scope.

H01–H03: unauthorized LSA/SAM/SECURITY requests (TP3). H02 has raw failure Keywords; the rule still detects the request, without decoding or inferring grant. H03 omits optional actor/process context.

H04–H06: explicitly approved backup, security audit and endpoint scanner requests (FP3). H07–H10: authorized outside-tree, injected File-type/mask controls and near-miss tree (TN4). H11: unauthorized request to another credential-provider configuration tree outside scope (FN1); no secret or success claim.

H12–H16: missing/damaged required evidence (UNKNOWN). H17–H19: wrong provider, string4656 and wrong4658. H20–H27:8 old-profile positive controls with original independent labels; H27 is4663 actual-right-use evidence, kept separate from request labels. H18 may route to both request and used-right profiles because its source ID is not typed correctly; no cross-scope truth is supplied.

New child17 routed/16 applicable/11 scored/6 incomplete: TP3/TN4/FP3/FN1. Pack27 covered8→24/evaluated8→19; shared eight-rule outcomes unchanged. No aggregate matrix, request-to-use correlation or incident deduplication is performed.

Public112 request records:111 evaluated,1 File-path record UNKNOWN under existing FALSE+UNKNOWN readiness policy;70LSA matches remain unscored without independent truth. Source applicability is not the same as evaluation readiness.

Run `python -m tools.compare_handle_pack`; see [Thai lesson16](../../lessons/16-sensitive-handle-request.md).
