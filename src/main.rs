use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

mod aws_api;
mod aws_time;
mod url_encoding;
mod xml_parsing;

use anyhow::{anyhow, bail, Context as AnyhowContext, Result};
use aws_api::AwsApi;
use lambda_runtime::{run, service_fn, Context, Error, LambdaEvent};
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tracing::{error, info, warn};
use uuid::Uuid;
use zip::ZipArchive;

const CFN_SUCCESS: &str = "SUCCESS";
const CFN_FAILED: &str = "FAILED";
const ENV_KEY_MOUNT_PATH: &str = "MOUNT_PATH";
const ENV_KEY_SKIP_CLEANUP: &str = "SKIP_CLEANUP";

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct CfnEvent {
    request_type: String,
    response_url: String,
    stack_id: String,
    request_id: String,
    logical_resource_id: String,
    #[serde(default)]
    physical_resource_id: Option<String>,
    #[serde(default)]
    resource_properties: Map<String, Value>,
    #[serde(default)]
    old_resource_properties: Map<String, Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
struct CfnResponse {
    status: String,
    reason: String,
    physical_resource_id: String,
    stack_id: String,
    request_id: String,
    logical_resource_id: String,
    no_echo: bool,
    data: Value,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .without_time()
        .init();

    run(service_fn(function_handler)).await
}

async fn function_handler(event: LambdaEvent<Value>) -> Result<Value, Error> {
    let (payload, ctx) = event.into_parts();
    let parsed: CfnEvent =
        serde_json::from_value(payload).context("unable to deserialize CloudFormation event")?;

    let mut safe_event = serde_json::to_value(&parsed).unwrap_or_else(|_| json!({}));
    if let Some(obj) = safe_event.as_object_mut() {
        obj.remove("ResponseURL");
    }
    info!("{}", safe_event);

    let physical_id_for_error = parsed.physical_resource_id.clone();
    let result = process_event(&parsed).await;

    match result {
        Ok((physical_id, data)) => {
            cfn_send(
                &parsed,
                &ctx,
                CFN_SUCCESS,
                data,
                Some(physical_id),
                false,
                None,
            )
            .await?;
        }
        Err(err) => {
            error!("{err:#}");
            cfn_send(
                &parsed,
                &ctx,
                CFN_FAILED,
                json!({}),
                physical_id_for_error,
                false,
                Some(err.to_string()),
            )
            .await?;
        }
    }

    Ok(json!({ "ok": true }))
}

async fn process_event(event: &CfnEvent) -> Result<(String, Value)> {
    let props = &event.resource_properties;
    let old_props = &event.old_resource_properties;

    let source_bucket_names = req_string_list(props, "SourceBucketNames")?;
    let source_object_keys = req_string_list(props, "SourceObjectKeys")?;
    if source_bucket_names.len() != source_object_keys.len() {
        bail!("'SourceBucketNames' and 'SourceObjectKeys' must be the same length");
    }

    let mut source_markers = opt_map_list(props, "SourceMarkers")
        .unwrap_or_else(|| vec![HashMap::new(); source_bucket_names.len()]);
    let mut source_markers_config = opt_map_list(props, "SourceMarkersConfig")
        .unwrap_or_else(|| vec![HashMap::new(); source_bucket_names.len()]);

    if source_markers.len() != source_bucket_names.len() {
        source_markers.resize_with(source_bucket_names.len(), HashMap::new);
    }
    if source_markers_config.len() != source_bucket_names.len() {
        source_markers_config.resize_with(source_bucket_names.len(), HashMap::new);
    }

    let dest_bucket_name = req_string(props, "DestinationBucketName")?;
    let mut dest_bucket_prefix =
        opt_string(props, "DestinationBucketKeyPrefix").unwrap_or_default();
    if dest_bucket_prefix == "/" {
        dest_bucket_prefix.clear();
    }

    let extract = opt_boolish(props, "Extract").unwrap_or(true);
    let retain_on_delete = opt_boolish(props, "RetainOnDelete").unwrap_or(true);
    let distribution_id = opt_string(props, "DistributionId").unwrap_or_default();
    let wait_for_distribution_invalidation =
        opt_boolish(props, "WaitForDistributionInvalidation").unwrap_or(true);
    let user_metadata = opt_map(props, "UserMetadata").unwrap_or_default();
    let system_metadata = opt_map(props, "SystemMetadata").unwrap_or_default();
    let prune = opt_boolish(props, "Prune").unwrap_or(true);
    let exclude = opt_string_list(props, "Exclude").unwrap_or_default();
    let include = opt_string_list(props, "Include").unwrap_or_default();
    let sign_content = opt_boolish(props, "SignContent").unwrap_or(false);
    let output_object_keys = opt_boolish(props, "OutputObjectKeys").unwrap_or(true);
    let aws_api = AwsApi::from_env(sign_content)?;

    let mut default_distribution_path = dest_bucket_prefix.clone();
    if !default_distribution_path.ends_with('/') {
        default_distribution_path.push('/');
    }
    if !default_distribution_path.starts_with('/') {
        default_distribution_path.insert(0, '/');
    }
    default_distribution_path.push('*');
    let distribution_paths = opt_string_list(props, "DistributionPaths")
        .unwrap_or_else(|| vec![default_distribution_path]);

    let s3_source_zips: Vec<String> = source_bucket_names
        .iter()
        .zip(source_object_keys.iter())
        .map(|(name, key)| format!("s3://{name}/{key}"))
        .collect();
    let s3_dest = format!("s3://{dest_bucket_name}/{dest_bucket_prefix}");

    let old_dest_bucket = opt_string(old_props, "DestinationBucketName").unwrap_or_default();
    let old_dest_prefix = opt_string(old_props, "DestinationBucketKeyPrefix").unwrap_or_default();
    let mut old_s3_dest = format!("s3://{old_dest_bucket}/{old_dest_prefix}");
    if old_s3_dest == "s3:///" {
        old_s3_dest.clear();
    }

    info!("| s3_dest: {}", sanitize_message(&s3_dest));
    info!(
        "| old_s3_dest: {}",
        sanitize_message(if old_s3_dest.is_empty() {
            ""
        } else {
            &old_s3_dest
        })
    );

    let request_type = event.request_type.as_str();
    let physical_id = if request_type == "Create" {
        format!("aws.cdk.s3deployment.{}", Uuid::new_v4())
    } else {
        event
            .physical_resource_id
            .clone()
            .ok_or_else(|| anyhow!("invalid request: request type is '{request_type}' but 'PhysicalResourceId' is not defined"))?
    };

    if request_type == "Delete" && !retain_on_delete {
        if !bucket_owned(&aws_api, &dest_bucket_name, &dest_bucket_prefix).await {
            aws_api.delete_prefix_from_uri(&s3_dest).await?;
        }
    }

    if request_type == "Update" && !retain_on_delete && old_s3_dest != s3_dest {
        if old_s3_dest.is_empty() {
            warn!("cannot delete old resource without old resource properties");
        } else {
            aws_api.delete_prefix_from_uri(&old_s3_dest).await?;
        }
    }

    if request_type == "Update" || request_type == "Create" {
        s3_deploy(
            &aws_api,
            &s3_source_zips,
            &s3_dest,
            &user_metadata,
            &system_metadata,
            prune,
            &exclude,
            &include,
            &source_markers,
            extract,
            &source_markers_config,
        )
        .await?;
    }

    if !distribution_id.is_empty() {
        cloudfront_invalidate(
            &aws_api,
            &distribution_id,
            &distribution_paths,
            wait_for_distribution_invalidation,
        )
        .await?;
    }

    let source_object_keys_data = if output_object_keys {
        props
            .get("SourceObjectKeys")
            .cloned()
            .unwrap_or_else(|| json!([]))
    } else {
        json!([])
    };

    let data = json!({
        "DestinationBucketArn": props.get("DestinationBucketArn").cloned().unwrap_or(Value::Null),
        "SourceObjectKeys": source_object_keys_data,
    });

    Ok((physical_id, data))
}

fn sanitize_message(message: &str) -> String {
    let sanitized = message.replace('\n', "").replace('\r', "");
    url_encoding::encode_component(&sanitized)
}

async fn s3_deploy(
    aws_api: &AwsApi,
    s3_source_zips: &[String],
    s3_dest: &str,
    user_metadata: &HashMap<String, Value>,
    system_metadata: &HashMap<String, Value>,
    prune: bool,
    exclude: &[String],
    include: &[String],
    source_markers: &[HashMap<String, Value>],
    extract: bool,
    source_markers_config: &[HashMap<String, Value>],
) -> Result<()> {
    if s3_source_zips.len() != source_markers.len() {
        bail!("'source_markers' and 's3_source_zips' must be the same length");
    }

    let workdir = if let Ok(mount_path) = std::env::var(ENV_KEY_MOUNT_PATH) {
        let p = PathBuf::from(mount_path).join(Uuid::new_v4().to_string());
        fs::create_dir_all(&p)?;
        p
    } else {
        let p = std::env::temp_dir().join(format!("bucketdeploymentrs-{}", Uuid::new_v4()));
        fs::create_dir_all(&p)?;
        p
    };
    info!("| workdir: {}", workdir.display());

    let contents_dir = workdir.join("contents");
    fs::create_dir_all(&contents_dir)?;

    let deploy_result = async {
        for (idx, s3_source_zip) in s3_source_zips.iter().enumerate() {
            let markers = source_markers.get(idx).cloned().unwrap_or_default();
            let markers_config = source_markers_config.get(idx).cloned().unwrap_or_default();

            if extract {
                let archive = workdir.join(Uuid::new_v4().to_string());
                info!("archive: {}", archive.display());
                aws_api
                    .download_s3_uri_to_file(s3_source_zip, &archive)
                    .await?;
                info!("| extracting archive to: {}", contents_dir.display());
                extract_and_replace_markers(&archive, &contents_dir, &markers, &markers_config)?;
            } else {
                info!("| copying archive to: {}", contents_dir.display());
                let _ = aws_api
                    .download_s3_uri_to_dir(s3_source_zip, &contents_dir)
                    .await?;
            }
        }

        aws_api
            .sync_directory_to_s3_uri(
                &contents_dir,
                s3_dest,
                prune,
                exclude,
                include,
                user_metadata,
                system_metadata,
            )
            .await
    }
    .await;

    if std::env::var(ENV_KEY_SKIP_CLEANUP).is_err() {
        let _ = fs::remove_dir_all(workdir);
    }

    deploy_result
}

async fn cloudfront_invalidate(
    aws_api: &AwsApi,
    distribution_id: &str,
    distribution_paths: &[String],
    wait_for_invalidation: bool,
) -> Result<()> {
    let invalidation_id = aws_api
        .create_cloudfront_invalidation(distribution_id, distribution_paths)
        .await?;

    if wait_for_invalidation {
        let waiter = aws_api
            .wait_for_cloudfront_invalidation(distribution_id, &invalidation_id)
            .await;

        if let Err(e) = waiter {
            return Err(anyhow!(
                "Unable to confirm that cache invalidation was successful. This may be a CloudFront regression as reported in https://github.com/aws/aws-cdk/issues/15891: {e}"
            ));
        }
    }

    Ok(())
}

async fn cfn_send(
    event: &CfnEvent,
    context: &Context,
    response_status: &str,
    response_data: Value,
    physical_resource_id: Option<String>,
    no_echo: bool,
    reason: Option<String>,
) -> Result<()> {
    let body = CfnResponse {
        status: response_status.to_string(),
        reason: reason.unwrap_or_else(|| {
            format!(
                "See the details in CloudWatch Log Stream: {}",
                context.request_id
            )
        }),
        physical_resource_id: physical_resource_id.unwrap_or_else(|| context.request_id.clone()),
        stack_id: event.stack_id.clone(),
        request_id: event.request_id.clone(),
        logical_resource_id: event.logical_resource_id.clone(),
        no_echo,
        data: response_data,
    };

    let body_str = serde_json::to_string(&body)?;
    info!("| response body:\n{}", body_str);

    let client = reqwest::Client::new();
    let response = client
        .put(&event.response_url)
        .header(CONTENT_TYPE, "")
        .header(CONTENT_LENGTH, body_str.len().to_string())
        .body(body_str)
        .send()
        .await
        .context("unable to send response to CloudFormation")?;

    if !response.status().is_success() {
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        bail!("CloudFormation response PUT failed: {} {}", status, text);
    }

    Ok(())
}

async fn bucket_owned(aws_api: &AwsApi, bucket_name: &str, key_prefix: &str) -> bool {
    aws_api.bucket_has_owner_tag(bucket_name, key_prefix).await
}

fn extract_and_replace_markers(
    archive: &Path,
    contents_dir: &Path,
    markers: &HashMap<String, Value>,
    markers_config: &HashMap<String, Value>,
) -> Result<()> {
    let file = File::open(archive)?;
    let mut zip = ZipArchive::new(file)?;
    let names: Vec<String> = zip.file_names().map(ToString::to_string).collect();
    zip.extract(contents_dir)?;

    for name in names {
        let path = contents_dir.join(name);
        if path.is_dir() {
            continue;
        }
        replace_markers(&path, markers, markers_config)?;
    }
    Ok(())
}

fn prepare_json_safe_markers(
    markers: &HashMap<String, Value>,
) -> Result<HashMap<Vec<u8>, Vec<u8>>> {
    let mut safe_markers = HashMap::new();
    for (key, value) in markers {
        let serialized = serde_json::to_string(value)?;
        let json_safe_value = if serialized.starts_with('"') && serialized.ends_with('"') {
            serialized[1..serialized.len() - 1].to_string()
        } else {
            serialized
        };
        safe_markers.insert(key.as_bytes().to_vec(), json_safe_value.as_bytes().to_vec());
    }
    Ok(safe_markers)
}

fn replace_markers(
    filename: &Path,
    markers: &HashMap<String, Value>,
    markers_config: &HashMap<String, Value>,
) -> Result<()> {
    if markers.is_empty() {
        return Ok(());
    }

    let outfile = filename.with_extension(format!(
        "{}new",
        filename
            .extension()
            .map(|ext| format!("{}.", ext.to_string_lossy()))
            .unwrap_or_default()
    ));

    let json_escape = markers_config
        .get("jsonEscape")
        .and_then(Value::as_str)
        .unwrap_or("false")
        .eq_ignore_ascii_case("true");

    let replace_tokens = if json_escape {
        prepare_json_safe_markers(markers)?
    } else {
        markers
            .iter()
            .map(|(k, v)| (k.as_bytes().to_vec(), value_to_plain_string(v).into_bytes()))
            .collect()
    };

    let mut in_reader = BufReader::new(File::open(filename)?);
    let mut out_writer = BufWriter::new(File::create(&outfile)?);
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = in_reader.read_until(b'\n', &mut line)?;
        if read == 0 {
            break;
        }
        let mut current = line.clone();
        for (token, replacement) in &replace_tokens {
            current = replace_all_bytes(&current, token, replacement);
        }
        out_writer.write_all(&current)?;
    }
    out_writer.flush()?;

    fs::remove_file(filename)?;
    fs::rename(outfile, filename)?;
    Ok(())
}

fn replace_all_bytes(input: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return input.to_vec();
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if i + needle.len() <= input.len() && &input[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

fn req_string(map: &Map<String, Value>, key: &str) -> Result<String> {
    opt_string(map, key).ok_or_else(|| anyhow!("missing request resource property '{key}'"))
}

fn req_string_list(map: &Map<String, Value>, key: &str) -> Result<Vec<String>> {
    opt_string_list(map, key).ok_or_else(|| anyhow!("missing request resource property '{key}'"))
}

fn opt_string(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(|v| match v {
        Value::String(s) => Some(s.clone()),
        _ => None,
    })
}

fn opt_string_list(map: &Map<String, Value>, key: &str) -> Option<Vec<String>> {
    map.get(key).and_then(|v| v.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect()
    })
}

fn opt_map(map: &Map<String, Value>, key: &str) -> Option<HashMap<String, Value>> {
    map.get(key)
        .and_then(Value::as_object)
        .map(|obj| obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
}

fn opt_map_list(map: &Map<String, Value>, key: &str) -> Option<Vec<HashMap<String, Value>>> {
    map.get(key).and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(Value::as_object)
            .map(|obj| obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .collect()
    })
}

fn opt_boolish(map: &Map<String, Value>, key: &str) -> Option<bool> {
    map.get(key).and_then(boolish)
}

fn boolish(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) => Some(s.eq_ignore_ascii_case("true")),
        Value::Number(n) => n.as_i64().map(|x| x != 0),
        _ => None,
    }
}

fn value_to_plain_string(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        s.to_string()
    } else {
        v.to_string()
    }
}
