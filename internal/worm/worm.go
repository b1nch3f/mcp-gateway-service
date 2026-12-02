// Package worm writes evidence to write-once storage: S3 Object Lock in
// compliance mode (design §10.1). Once written, a record cannot be changed
// or deleted until its retention date, by anyone, including admins.
package worm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// Store writes and reads locked records.
type Store interface {
	// Put writes a new record locked until retainUntil. It fails if the key
	// already exists.
	Put(ctx context.Context, key string, body []byte, retainUntil time.Time) error
	// ExtendRetention moves a record's lock later. Locks can never be shortened.
	ExtendRetention(ctx context.Context, key string, retainUntil time.Time) error
	// Get reads a record.
	Get(ctx context.Context, key string) ([]byte, error)
}

// ErrExists means a record with this key was already written.
var ErrExists = errors.New("record already exists")

// S3Config configures an S3 or S3-compatible endpoint.
type S3Config struct {
	Endpoint  string // empty for Amazon S3
	Region    string
	AccessKey string
	SecretKey string
	Bucket    string
	PathStyle bool // true for most S3-compatible servers
}

// S3 stores records in an S3 bucket with Object Lock.
type S3 struct {
	client *s3.Client
	bucket string
}

// NewS3 creates a client. Call EnsureBucket before first use.
func NewS3(cfg S3Config) *S3 {
	opts := s3.Options{
		Region:       cfg.Region,
		Credentials:  credentials.NewStaticCredentialsProvider(cfg.AccessKey, cfg.SecretKey, ""),
		UsePathStyle: cfg.PathStyle,
		// Never retry writes automatically; a failed Put is reported, not repeated.
		RetryMaxAttempts: 1,
	}
	if cfg.Endpoint != "" {
		opts.BaseEndpoint = aws.String(cfg.Endpoint)
	}
	return &S3{client: s3.New(opts), bucket: cfg.Bucket}
}

// EnsureBucket creates the bucket with Object Lock enabled if it does not
// exist, and checks that Object Lock is enabled if it does.
func (s *S3) EnsureBucket(ctx context.Context) error {
	_, err := s.client.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket:                     aws.String(s.bucket),
		ObjectLockEnabledForBucket: aws.Bool(true),
	})
	var owned *types.BucketAlreadyOwnedByYou
	var exists *types.BucketAlreadyExists
	if err != nil && !errors.As(err, &owned) && !errors.As(err, &exists) {
		return fmt.Errorf("create bucket: %w", err)
	}
	cfg, err := s.client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: aws.String(s.bucket)})
	if err != nil {
		return fmt.Errorf("read object lock configuration: %w", err)
	}
	if cfg.ObjectLockConfiguration == nil || cfg.ObjectLockConfiguration.ObjectLockEnabled != types.ObjectLockEnabledEnabled {
		return fmt.Errorf("bucket %s does not have Object Lock enabled", s.bucket)
	}
	return nil
}

// Put writes a new locked record.
func (s *S3) Put(ctx context.Context, key string, body []byte, retainUntil time.Time) error {
	sum := sha256.Sum256(body)
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:                    aws.String(s.bucket),
		Key:                       aws.String(key),
		Body:                      bytes.NewReader(body),
		ContentType:               aws.String("application/json"),
		ChecksumSHA256:            aws.String(base64.StdEncoding.EncodeToString(sum[:])),
		ObjectLockMode:            types.ObjectLockModeCompliance,
		ObjectLockRetainUntilDate: aws.Time(retainUntil.UTC()),
		IfNoneMatch:               aws.String("*"), // never add a newer version over existing evidence
	})
	if isPreconditionFailed(err) {
		return ErrExists
	}
	return err
}

// ExtendRetention moves a record's lock later.
func (s *S3) ExtendRetention(ctx context.Context, key string, retainUntil time.Time) error {
	_, err := s.client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(key),
		Retention: &types.ObjectLockRetention{
			Mode:            types.ObjectLockRetentionModeCompliance,
			RetainUntilDate: aws.Time(retainUntil.UTC()),
		},
	})
	return err
}

// Get reads a record.
func (s *S3) Get(ctx context.Context, key string) ([]byte, error) {
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)})
	if err != nil {
		return nil, err
	}
	defer out.Body.Close()
	return io.ReadAll(io.LimitReader(out.Body, 1<<20))
}

func isPreconditionFailed(err error) bool {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "PreconditionFailed", "ConditionalRequestConflict":
			return true
		}
	}
	return false
}
