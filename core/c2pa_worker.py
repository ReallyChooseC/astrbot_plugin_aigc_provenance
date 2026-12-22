"""One-file, offline C2PA worker. Run with the SAME interpreter as AstrBot.

No provider keys are passed to this process. Unknown/unsupported settings fail
closed instead of retrying with verification disabled.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> None:
    try:
        import c2pa
    except (ImportError, OSError):
        print(json.dumps({'status': 'unavailable', 'reason': 'c2pa-python 未安装或原生库无法加载。'}))
        return
    try:
        # A hard memory limit on Unix complements the parent process timeout.
        try:
            import resource
            resource.setrlimit(resource.RLIMIT_AS, (1536 * 1024**2, 1536 * 1024**2))
        except (ImportError, ValueError, OSError):
            pass
        config = {
            'verify': {'verify_after_reading': True, 'verify_trust': True,
                       'verify_timestamp_trust': True, 'remote_manifest_fetch': False,
                       'ocsp_fetch': False},
            'core': {'allowed_network_hosts': [], 'allow_redirects': False,
                     'decode_identity_assertions': False,
                     'max_decompressed_manifest_size_in_mb': 16},
        }
        if len(sys.argv) > 2 and sys.argv[2]:
            anchors = Path(sys.argv[2]).read_text(encoding='utf-8')
            # Cached official lists retain separate signer/TSA purposes. An explicit PEM
            # is a user-supplied manifest trust list, not an arbitrary image certificate.
            if anchors.lstrip().startswith('{'):
                config['trust'] = json.loads(anchors)
            else:
                config['trust'] = {'anchors': [
                    {'trust_kind': 'manifest', 'trust_anchors': anchors}]}
            if not isinstance(config['trust'], dict) or not config['trust'].get('anchors'):
                raise ValueError('invalid trust configuration')
        with c2pa.Context.from_dict(config) as context:
            with c2pa.Reader(sys.argv[1], context=context) as reader:
                raw = reader.json()
        if len(raw.encode('utf-8')) > 2_000_000:
            print(json.dumps({'status': 'error', 'reason': 'C2PA 数据过大。'}))
            return
        data = json.loads(raw)
        print(json.dumps({'status': 'ok', 'data': data}, ensure_ascii=False))
    except Exception as exc:
        # Library exceptions can contain remote URLs. Keep only known safe descriptions.
        text = str(exc).lower()
        if any(s in text for s in ('no manifest', 'manifest not found', 'no jumbf', 'jumbf not found')):
            result = {'status': 'ok', 'data': {'manifests': {}}}
        else:
            result = {'status': 'error', 'reason': 'C2PA 读取或验证失败；不会将此当作未检出。'}
        print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
