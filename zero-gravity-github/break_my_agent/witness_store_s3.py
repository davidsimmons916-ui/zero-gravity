"""Witness receipts on storage the protected host cannot delete (v0.4.0).

Drop-in replacement for witness.WriteOnceDir (same two methods: put_once, list_records).

  - S3 Object Lock in COMPLIANCE mode: nobody, including the account root user, can delete
    or overwrite a receipt until its retention date passes.
  - IfNoneMatch='*': the put fails if the key already exists (write-once at the API level).
  - SHA-256 checksum on every upload: corrupted uploads are rejected by S3.

Setup (once, in a SEPARATE AWS account from anything the protected host can reach):
  aws s3api create-bucket --bucket zg-witness-<you> --object-lock-enabled-for-bucket ...
  Give the witness a role that can PutObject/GetObject/ListBucket on that bucket and nothing
  else (no DeleteObject, no PutBucketObjectLockConfiguration, no PutBucketPolicy).

Trust limit: this protects receipts once written. The witness LOGIC (and its signing key) must
also run off-host (e.g. a cloud function in that account) for the full guarantee.
Requires: pip install boto3 (only when you use this store).
"""
import datetime, json


class S3ObjectLockStore:
    def __init__(self, bucket, prefix='receipts/', *, client=None, retention_days=365, mode='COMPLIANCE'):
        if mode not in ('COMPLIANCE', 'GOVERNANCE'):
            raise ValueError('mode must be COMPLIANCE or GOVERNANCE')
        if not 1 <= int(retention_days) <= 36500:
            raise ValueError('retention_days out of range')
        if client is None:
            import boto3  # optional dependency
            client = boto3.client('s3')
        self.s3, self.bucket = client, bucket
        self.prefix = prefix if prefix.endswith('/') else prefix + '/'
        self.retention_days, self.mode = int(retention_days), mode

    def put_once(self, name, data: bytes):
        if not name or '/' in name or '\\' in name or name.startswith('.'):
            raise ValueError('invalid record name')
        until = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=self.retention_days)
        try:
            self.s3.put_object(Bucket=self.bucket, Key=self.prefix + name, Body=data,
                               IfNoneMatch='*', ChecksumAlgorithm='SHA256',
                               ObjectLockMode=self.mode, ObjectLockRetainUntilDate=until,
                               ContentType='application/json')
        except Exception as e:
            code = getattr(e, 'response', {}).get('Error', {}).get('Code', '')
            if code in ('PreconditionFailed', 'ConditionalRequestConflict'):
                raise FileExistsError(name) from e   # same behavior as WriteOnceDir
            raise

    def list_records(self):
        keys, token = [], None
        while True:
            kw = {'Bucket': self.bucket, 'Prefix': self.prefix}
            if token:
                kw['ContinuationToken'] = token
            page = self.s3.list_objects_v2(**kw)
            keys += [o['Key'] for o in page.get('Contents', [])]
            if not page.get('IsTruncated'):
                break
            token = page.get('NextContinuationToken')
        return [json.loads(self.s3.get_object(Bucket=self.bucket, Key=k)['Body'].read()) for k in sorted(keys)]
