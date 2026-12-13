package tf

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// NewR2S3Client builds an aws-sdk-go-v2 S3 client configured for Cloudflare R2
// using explicit static credentials, path-style addressing, and custom BaseEndpoint.
// It never loads ambient ~/.aws profiles or AWS_* environment variables so EC2
// credentials in the same process cannot cross over into R2 requests.
func NewR2S3Client(ctx context.Context, endpoint, region string, sec R2Secrets) (*s3.Client, error) {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if endpoint == "" {
		return nil, errors.New("R2 endpoint is required.")
	}
	if strings.TrimSpace(sec.AccessKeyID) == "" || strings.TrimSpace(sec.SecretAccessKey) == "" {
		return nil, errors.New("R2 Access Key ID and Secret Access Key are required.")
	}
	if strings.TrimSpace(region) == "" {
		region = "auto"
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(region),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
			strings.TrimSpace(sec.AccessKeyID),
			strings.TrimSpace(sec.SecretAccessKey),
			"",
		)),
		// Isolate from any local shared config/credentials files intended for EC2.
		awsconfig.WithSharedConfigFiles([]string{}),
		awsconfig.WithSharedCredentialsFiles([]string{}),
	)
	if err != nil {
		return nil, fmt.Errorf("build R2 S3 config: %w", err)
	}
	return s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(endpoint)
		o.UsePathStyle = true
	}), nil
}

// HeadR2Bucket checks bucket reachability and authentication using HeadBucket.
func HeadR2Bucket(ctx context.Context, client *s3.Client, bucket string) error {
	_, err := client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)})
	return err
}
