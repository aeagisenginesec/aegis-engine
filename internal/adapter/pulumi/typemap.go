// typemap.go — Pulumi type tokens to canonical (Terraform-style) resource types.
//
// Pulumi type tokens have the form <package>:<module>:<Type>, e.g.
// aws:s3:Bucket, azure-native:storage:StorageAccount, gcp:storage:Bucket.
// The table below maps the tokens seen in real Pulumi YAML programs to the
// canonical types consumed by the rule packs, plus the provider label.
//
// Tokens absent from the table fall back to a sanitized derivation
// (see normalizeType): the provider prefix is kept and the type is
// snake_cased. Fallbacks emit a warning diagnostic so users know some
// rules may not apply.
package pulumi

import (
	"strings"
	"unicode"
)

type typeMapping struct {
	tfType   string // canonical type, e.g. aws_s3_bucket
	provider string // aws | azure | gcp
}

var pulumiTypeTable = map[string]typeMapping{
	// ---- AWS (aws classic provider) ----
	"aws:s3:Bucket":                                    {"aws_s3_bucket", "aws"},
	"aws:s3:BucketV2":                                  {"aws_s3_bucket", "aws"},
	"aws:s3:BucketPolicy":                              {"aws_s3_bucket_policy", "aws"},
	"aws:s3:BucketAcl":                                 {"aws_s3_bucket_acl", "aws"},
	"aws:s3:BucketAclV2":                               {"aws_s3_bucket_acl", "aws"},
	"aws:s3:BucketVersioning":                          {"aws_s3_bucket_versioning", "aws"},
	"aws:s3:BucketVersioningV2":                        {"aws_s3_bucket_versioning", "aws"},
	"aws:s3:BucketServerSideEncryptionConfiguration":   {"aws_s3_bucket_server_side_encryption_configuration", "aws"},
	"aws:s3:BucketServerSideEncryptionConfigurationV2": {"aws_s3_bucket_server_side_encryption_configuration", "aws"},
	"aws:s3:BucketPublicAccessBlock":                   {"aws_s3_bucket_public_access_block", "aws"},
	"aws:s3:BucketLogging":                             {"aws_s3_bucket_logging", "aws"},
	"aws:s3:BucketLoggingV2":                           {"aws_s3_bucket_logging", "aws"},
	"aws:s3:BucketNotification":                        {"aws_s3_bucket_notification", "aws"},
	"aws:s3:BucketReplicationConfig":                   {"aws_s3_bucket_replication_configuration", "aws"},
	"aws:ec2:Instance":                                 {"aws_instance", "aws"},
	"aws:ec2:SecurityGroup":                            {"aws_security_group", "aws"},
	"aws:ec2:Vpc":                                      {"aws_vpc", "aws"},
	"aws:ec2:Subnet":                                   {"aws_subnet", "aws"},
	"aws:ec2:InternetGateway":                          {"aws_internet_gateway", "aws"},
	"aws:ec2:RouteTable":                               {"aws_route_table", "aws"},
	"aws:ec2:Route":                                    {"aws_route", "aws"},
	"aws:ec2:EbsVolume":                                {"aws_ebs_volume", "aws"},
	"aws:ec2:Snapshot":                                 {"aws_ebs_snapshot", "aws"},
	"aws:ec2:LaunchTemplate":                           {"aws_launch_template", "aws"},
	"aws:ec2:KeyPair":                                  {"aws_key_pair", "aws"},
	"aws:ec2:NetworkAcl":                               {"aws_network_acl", "aws"},
	"aws:ec2:NetworkAclRule":                           {"aws_network_acl_rule", "aws"},
	"aws:iam:Role":                                     {"aws_iam_role", "aws"},
	"aws:iam:Policy":                                   {"aws_iam_policy", "aws"},
	"aws:iam:RolePolicy":                               {"aws_iam_role_policy", "aws"},
	"aws:iam:RolePolicyAttachment":                     {"aws_iam_role_policy_attachment", "aws"},
	"aws:iam:User":                                     {"aws_iam_user", "aws"},
	"aws:iam:UserPolicy":                               {"aws_iam_user_policy", "aws"},
	"aws:iam:Group":                                    {"aws_iam_group", "aws"},
	"aws:iam:AccessKey":                                {"aws_iam_access_key", "aws"},
	"aws:iam:InstanceProfile":                          {"aws_iam_instance_profile", "aws"},
	"aws:rds:Instance":                                 {"aws_db_instance", "aws"},
	"aws:rds:Cluster":                                  {"aws_rds_cluster", "aws"},
	"aws:rds:ClusterInstance":                          {"aws_rds_cluster_instance", "aws"},
	"aws:rds:ParameterGroup":                           {"aws_db_parameter_group", "aws"},
	"aws:rds:SubnetGroup":                              {"aws_db_subnet_group", "aws"},
	"aws:lambda:Function":                              {"aws_lambda_function", "aws"},
	"aws:lambda:Permission":                            {"aws_lambda_permission", "aws"},
	"aws:lambda:EventSourceMapping":                    {"aws_lambda_event_source_mapping", "aws"},
	"aws:elb:LoadBalancer":                             {"aws_elb", "aws"},
	"aws:lb:LoadBalancer":                              {"aws_lb", "aws"},
	"aws:lb:Listener":                                  {"aws_lb_listener", "aws"},
	"aws:lb:TargetGroup":                               {"aws_lb_target_group", "aws"},
	"aws:cloudtrail:Trail":                             {"aws_cloudtrail", "aws"},
	"aws:kms:Key":                                      {"aws_kms_key", "aws"},
	"aws:kms:Alias":                                    {"aws_kms_alias", "aws"},
	"aws:secretsmanager:Secret":                        {"aws_secretsmanager_secret", "aws"},
	"aws:secretsmanager:SecretVersion":                 {"aws_secretsmanager_secret_version", "aws"},
	"aws:ssm:Parameter":                                {"aws_ssm_parameter", "aws"},
	"aws:sqs:Queue":                                    {"aws_sqs_queue", "aws"},
	"aws:sqs:QueuePolicy":                              {"aws_sqs_queue_policy", "aws"},
	"aws:sns:Topic":                                    {"aws_sns_topic", "aws"},
	"aws:sns:TopicPolicy":                              {"aws_sns_topic_policy", "aws"},
	"aws:dynamodb:Table":                               {"aws_dynamodb_table", "aws"},
	"aws:ebs:Volume":                                   {"aws_ebs_volume", "aws"},
	"aws:eks:Cluster":                                  {"aws_eks_cluster", "aws"},
	"aws:eks:NodeGroup":                                {"aws_eks_node_group", "aws"},
	"aws:ecs:Cluster":                                  {"aws_ecs_cluster", "aws"},
	"aws:ecs:Service":                                  {"aws_ecs_service", "aws"},
	"aws:ecs:TaskDefinition":                           {"aws_ecs_task_definition", "aws"},
	"aws:ecr:Repository":                               {"aws_ecr_repository", "aws"},
	"aws:ecr:RepositoryPolicy":                         {"aws_ecr_repository_policy", "aws"},
	"aws:cloudfront:Distribution":                      {"aws_cloudfront_distribution", "aws"},
	"aws:route53:Zone":                                 {"aws_route53_zone", "aws"},
	"aws:route53:Record":                               {"aws_route53_record", "aws"},
	"aws:acm:Certificate":                              {"aws_acm_certificate", "aws"},
	"aws:apigateway:RestApi":                           {"aws_api_gateway_rest_api", "aws"},
	"aws:apigateway:Method":                            {"aws_api_gateway_method", "aws"},
	"aws:apigateway:Resource":                          {"aws_api_gateway_resource", "aws"},
	"aws:apigateway:Stage":                             {"aws_api_gateway_stage", "aws"},
	"aws:apigatewayv2:Api":                             {"aws_apigatewayv2_api", "aws"},
	"aws:apigatewayv2:Stage":                           {"aws_apigatewayv2_stage", "aws"},
	"aws:redshift:Cluster":                             {"aws_redshift_cluster", "aws"},
	"aws:elasticache:Cluster":                          {"aws_elasticache_cluster", "aws"},
	"aws:elasticache:ReplicationGroup":                 {"aws_elasticache_replication_group", "aws"},
	"aws:elasticache:User":                             {"aws_elasticache_user", "aws"},
	"aws:efs:FileSystem":                               {"aws_efs_file_system", "aws"},
	"aws:opensearch:Domain":                            {"aws_opensearch_domain", "aws"},
	"aws:msk:Cluster":                                  {"aws_msk_cluster", "aws"},
	"aws:memorydb:Cluster":                             {"aws_memorydb_cluster", "aws"},
	"aws:cloudwatch:LogGroup":                          {"aws_cloudwatch_log_group", "aws"},
	"aws:cloudwatch:MetricAlarm":                       {"aws_cloudwatch_metric_alarm", "aws"},
	"aws:wafv2:WebAcl":                                 {"aws_wafv2_web_acl", "aws"},
	"aws:backup:Vault":                                 {"aws_backup_vault", "aws"},
	"aws:backup:Plan":                                  {"aws_backup_plan", "aws"},
	"aws:guardduty:Detector":                           {"aws_guardduty_detector", "aws"},
	"aws:config:Recorder":                              {"aws_config_configuration_recorder", "aws"},
	"aws:codebuild:Project":                            {"aws_codebuild_project", "aws"},

	// ---- Azure (azure-native provider) ----
	"azure-native:storage:StorageAccount":         {"azurerm_storage_account", "azure"},
	"azure-native:storage:BlobContainer":          {"azurerm_storage_container", "azure"},
	"azure-native:keyvault:Vault":                 {"azurerm_key_vault", "azure"},
	"azure-native:resources:ResourceGroup":        {"azurerm_resource_group", "azure"},
	"azure-native:authorization:RoleAssignment":   {"azurerm_role_assignment", "azure"},
	"azure-native:network:VirtualNetwork":         {"azurerm_virtual_network", "azure"},
	"azure-native:network:NetworkSecurityGroup":   {"azurerm_network_security_group", "azure"},
	"azure-native:network:PublicIPAddress":        {"azurerm_public_ip", "azure"},
	"azure-native:compute:VirtualMachine":         {"azurerm_virtual_machine", "azure"},
	"azure-native:sql:Server":                     {"azurerm_mssql_server", "azure"},
	"azure-native:sql:Database":                   {"azurerm_mssql_database", "azure"},
	"azure-native:sql:FirewallRule":               {"azurerm_mssql_firewall_rule", "azure"},
	"azure-native:dbforpostgresql:FlexibleServer": {"azurerm_postgresql_flexible_server", "azure"},
	"azure-native:web:AppService":                 {"azurerm_app_service", "azure"},
	// WebApp is azure-native's generic web-app type (kind: app / functionapp);
	// the ARM adapter maps Microsoft.Web/sites to azurerm_app_service too,
	// and AEGIS-AZURE-011 covers that type. (Phase B: r6101/r6105 were
	// invisible to every rule as pulumi_azure_native_web_webapp.)
	"azure-native:web:WebApp":                      {"azurerm_app_service", "azure"},
	"azure-native:web:AppServicePlan":              {"azurerm_app_service_plan", "azure"},
	"azure-native:containerservice:ManagedCluster": {"azurerm_kubernetes_cluster", "azure"},
	"azure-native:containerregistry:Registry":      {"azurerm_container_registry", "azure"},
	"azure-native:documentdb:DatabaseAccount":      {"azurerm_cosmosdb_account", "azure"},
	"azure-native:operationalinsights:Workspace":   {"azurerm_log_analytics_workspace", "azure"},
	"azure-native:insights:Component":              {"azurerm_application_insights", "azure"},
	"azure-native:eventhub:Namespace":              {"azurerm_eventhub_namespace", "azure"},
	"azure-native:servicebus:Namespace":            {"azurerm_servicebus_namespace", "azure"},
	"azure-native:apimanagement:Service":           {"azurerm_api_management", "azure"},
	"azure-native:cdn:Profile":                     {"azurerm_cdn_profile", "azure"},
	"azure-native:frontdoor:FrontDoor":             {"azurerm_frontdoor", "azure"},
	"azure-native:recoveryservices:Vault":          {"azurerm_recovery_services_vault", "azure"},
	"azure-native:automation:AutomationAccount":    {"azurerm_automation_account", "azure"},
	"azure-native:cache:Redis":                     {"azurerm_redis_cache", "azure"},
	"azure-native:devices:IotHubResource":          {"azurerm_iothub", "azure"},
	"azure-native:cognitiveservices:Account":       {"azurerm_cognitive_account", "azure"},
	"azure-native:datafactory:Factory":             {"azurerm_data_factory", "azure"},

	// ---- GCP (gcp provider) ----
	"gcp:storage:Bucket":              {"google_storage_bucket", "gcp"},
	"gcp:storage:BucketIAMBinding":    {"google_storage_bucket_iam_binding", "gcp"},
	"gcp:compute:Instance":            {"google_compute_instance", "gcp"},
	"gcp:compute:Network":             {"google_compute_network", "gcp"},
	"gcp:compute:Subnetwork":          {"google_compute_subnetwork", "gcp"},
	"gcp:compute:Firewall":            {"google_compute_firewall", "gcp"},
	"gcp:compute:Disk":                {"google_compute_disk", "gcp"},
	"gcp:compute:InstanceTemplate":    {"google_compute_instance_template", "gcp"},
	"gcp:sql:DatabaseInstance":        {"google_sql_database_instance", "gcp"},
	"gcp:container:Cluster":           {"google_container_cluster", "gcp"},
	"gcp:container:NodePool":          {"google_container_node_pool", "gcp"},
	"gcp:bigquery:Dataset":            {"google_bigquery_dataset", "gcp"},
	"gcp:bigquery:Table":              {"google_bigquery_table", "gcp"},
	"gcp:pubsub:Topic":                {"google_pubsub_topic", "gcp"},
	"gcp:pubsub:Subscription":         {"google_pubsub_subscription", "gcp"},
	"gcp:secretmanager:Secret":        {"google_secret_manager_secret", "gcp"},
	"gcp:kms:KeyRing":                 {"google_kms_key_ring", "gcp"},
	"gcp:kms:CryptoKey":               {"google_kms_crypto_key", "gcp"},
	"gcp:dns:ManagedZone":             {"google_dns_managed_zone", "gcp"},
	"gcp:cloudrun:Service":            {"google_cloud_run_service", "gcp"},
	"gcp:functions:Function":          {"google_cloudfunctions_function", "gcp"},
	"gcp:redis:Instance":              {"google_redis_instance", "gcp"},
	"gcp:spanner:Instance":            {"google_spanner_instance", "gcp"},
	"gcp:spanner:Database":            {"google_spanner_database", "gcp"},
	"gcp:artifactregistry:Repository": {"google_artifact_registry_repository", "gcp"},
	"gcp:serviceaccount:Account":      {"google_service_account", "gcp"},
	"gcp:serviceaccount:Key":          {"google_service_account_key", "gcp"},
	"gcp:projects:IAMBinding":         {"google_project_iam_binding", "gcp"},
	"gcp:projects:IAMMember":          {"google_project_iam_member", "gcp"},
	"gcp:logging:ProjectSink":         {"google_logging_project_sink", "gcp"},
	"gcp:monitoring:AlertPolicy":      {"google_monitoring_alert_policy", "gcp"},
	"gcp:dataproc:Cluster":            {"google_dataproc_cluster", "gcp"},
	"gcp:composer:Environment":        {"google_composer_environment", "gcp"},
	"gcp:ml:Model":                    {"google_vertex_ai_model", "gcp"},
	"gcp:bigtable:Instance":           {"google_bigtable_instance", "gcp"},
	"gcp:firestore:Database":          {"google_firestore_database", "gcp"},
	"gcp:cdn:BackendBucket":           {"google_compute_backend_bucket", "gcp"},
	"gcp:loadbalancing:URLMap":        {"google_compute_url_map", "gcp"},
	// Additional high-value tokens (left-issues fix 2026-12-07).
	"aws:ec2:TransitGateway":                           {"aws_ec2_transit_gateway", "aws"},
	"aws:ec2:ClientVpnEndpoint":                        {"aws_ec2_client_vpn_endpoint", "aws"},
	"aws:ec2:NetworkInterface":                         {"aws_network_interface", "aws"},
	"aws:ec2:VpnGateway":                               {"aws_vpn_gateway", "aws"},
	"aws:lambda:Alias":                                 {"aws_lambda_alias", "aws"},
	"aws:eks:FargateProfile":                           {"aws_eks_fargate_profile", "aws"},
	"aws:eks:Addon":                                    {"aws_eks_addon", "aws"},
	"aws:lb:ListenerRule":                              {"aws_lb_listener_rule", "aws"},
	"aws:apigateway:Authorizer":                        {"aws_api_gateway_authorizer", "aws"},
	"aws:apigateway:Deployment":                        {"aws_api_gateway_deployment", "aws"},
	"aws:apigateway:DomainName":                        {"aws_api_gateway_domain_name", "aws"},
	"aws:apigatewayv2:Route":                           {"aws_apigatewayv2_route", "aws"},
	"aws:apigatewayv2:Integration":                     {"aws_apigatewayv2_integration", "aws"},
	"aws:apigatewayv2:Authorizer":                      {"aws_apigatewayv2_authorizer", "aws"},
	"aws:cognito:UserPool":                             {"aws_cognito_user_pool", "aws"},
	"aws:cognito:IdentityPool":                         {"aws_cognito_identity_pool", "aws"},
	"aws:codepipeline:Pipeline":                        {"aws_codepipeline", "aws"},
	"aws:codecommit:Repository":                        {"aws_codecommit_repository", "aws"},
	"aws:elasticbeanstalk:Environment":                 {"aws_elastic_beanstalk_environment", "aws"},
	"aws:lightsail:Instance":                           {"aws_lightsail_instance", "aws"},
	"aws:mq:Broker":                                    {"aws_mq_broker", "aws"},
	"aws:transfer:Server":                              {"aws_transfer_server", "aws"},
	"aws:directoryservice:Directory":                   {"aws_directory_service_directory", "aws"},
	"aws:fsx:LustreFileSystem":                         {"aws_fsx_lustre_file_system", "aws"},
	"aws:dms:ReplicationInstance":                      {"aws_dms_replication_instance", "aws"},
	"aws:ram:ResourceShare":                            {"aws_ram_resource_share", "aws"},
	"aws:organizations:Account":                        {"aws_organizations_account", "aws"},
	"aws:organizations:Policy":                         {"aws_organizations_policy", "aws"},
	"aws:apprunner:Service":                            {"aws_apprunner_service", "aws"},
	"aws:amplify:App":                                  {"aws_amplify_app", "aws"},
	"aws:efs:AccessPoint":                              {"aws_efs_access_point", "aws"},
	"aws:sagemaker:Model":                              {"aws_sagemaker_model", "aws"},
	"aws:sagemaker:Endpoint":                           {"aws_sagemaker_endpoint", "aws"},
	"aws:cloudwatch:EventBus":                          {"aws_cloudwatch_event_bus", "aws"},
	"aws:appsync:ApiKey":                               {"aws_appsync_api_key", "aws"},
	"aws:autoscaling:Policy":                           {"aws_autoscaling_policy", "aws"},
	"aws:networkfirewall:Firewall":                     {"aws_networkfirewall_firewall", "aws"},
	"aws:globalaccelerator:Accelerator":                {"aws_globalaccelerator_accelerator", "aws"},
	"aws:cloudfront:OriginAccessControl":               {"aws_cloudfront_origin_access_control", "aws"},
	"aws:acmpca:CertificateAuthority":                  {"aws_acmpca_certificate_authority", "aws"},
	"aws:accessanalyzer:Analyzer":                      {"aws_accessanalyzer_analyzer", "aws"},
	"aws:route53:ResolverEndpoint":                     {"aws_route53_resolver_endpoint", "aws"},
	"aws:iot:Policy":                                   {"aws_iot_policy", "aws"},
	"aws:iot:Thing":                                    {"aws_iot_thing", "aws"},
	"aws:workspaces:Workspace":                         {"aws_workspaces_workspace", "aws"},
	"azure-native:dbformysql:FlexibleServer":           {"azurerm_mysql_flexible_server", "azure"},
	"azure-native:dbformariadb:Server":                 {"azurerm_mariadb_server", "azure"},
	"azure-native:network:ApplicationGateway":          {"azurerm_application_gateway", "azure"},
	"azure-native:network:Firewall":                    {"azurerm_firewall", "azure"},
	"azure-native:network:PrivateEndpoint":             {"azurerm_private_endpoint", "azure"},
	"azure-native:network:LoadBalancer":                {"azurerm_lb", "azure"},
	"azure-native:compute:VirtualMachineScaleSet":      {"azurerm_linux_virtual_machine_scale_set", "azure"},
	"azure-native:compute:Disk":                        {"azurerm_managed_disk", "azure"},
	"azure-native:web:StaticSite":                      {"azurerm_static_site", "azure"},
	"azure-native:search:Service":                      {"azurerm_search_service", "azure"},
	"azure-native:signalrservice:SignalR":              {"azurerm_signalr_service", "azure"},
	"azure-native:notificationhubs:Namespace":          {"azurerm_notification_hub_namespace", "azure"},
	"azure-native:streamanalytics:StreamingJob":        {"azurerm_stream_analytics_job", "azure"},
	"azure-native:hdinsight:Cluster":                   {"azurerm_hdinsight_hadoop_cluster", "azure"},
	"azure-native:batch:BatchAccount":                  {"azurerm_batch_account", "azure"},
	"azure-native:machinelearningservices:Workspace":   {"azurerm_machine_learning_workspace", "azure"},
	"azure-native:security:AdvancedThreatProtection":   {"azurerm_advanced_threat_protection", "azure"},
	"gcp:compute:Router":                               {"google_compute_router", "gcp"},
	"gcp:compute:BackendService":                       {"google_compute_backend_service", "gcp"},
	"gcp:compute:HealthCheck":                          {"google_compute_health_check", "gcp"},
	"gcp:compute:InstanceGroupManager":                 {"google_compute_instance_group_manager", "gcp"},
	"gcp:sql:User":                                     {"google_sql_user", "gcp"},
	"gcp:sql:Database":                                 {"google_sql_database", "gcp"},
	"gcp:storage:BucketIAMMember":                      {"google_storage_bucket_iam_member", "gcp"},
	"gcp:cloudfunctions:Function":                      {"google_cloudfunctions_function", "gcp"},
	"gcp:cloudrunv2:Service":                           {"google_cloud_run_v2_service", "gcp"},
	"gcp:artifactregistry:RepositoryIamMember":         {"google_artifact_registry_repository_iam_member", "gcp"},
	"gcp:secretmanager:SecretVersion":                  {"google_secret_manager_secret_version", "gcp"},
	"gcp:kms:CryptoKeyIAMBinding":                      {"google_kms_crypto_key_iam_binding", "gcp"},
	"gcp:projects:IAMPolicy":                           {"google_project_iam_policy", "gcp"},
	"gcp:serviceaccount:IAMBinding":                    {"google_service_account_iam_binding", "gcp"},
	"gcp:cloudbuild:Trigger":                           {"google_cloudbuild_trigger", "gcp"},
	"gcp:dataflow:Job":                                 {"google_dataflow_job", "gcp"},
	"gcp:dataproc:Job":                                 {"google_dataproc_job", "gcp"},
	"gcp:composer:EnvironmentIamBinding":               {"google_composer_environment", "gcp"},
	"gcp:notebooks:Instance":                           {"google_notebooks_instance", "gcp"},
	"gcp:aiplatform:Dataset":                           {"google_vertex_ai_dataset", "gcp"},
	"aws:iam:AccountPasswordPolicy":                    {"aws_iam_account_password_policy", "aws"},
	"aws:neptune:Cluster":                              {"aws_neptune_cluster", "aws"},
	"aws:iam:GroupPolicy":                              {"aws_iam_group_policy", "aws"},
	"aws:docdb:Cluster":                                {"aws_docdb_cluster", "aws"},
	"aws:elasticsearch:Domain":                         {"aws_elasticsearch_domain", "aws"},
	"aws:sagemaker:NotebookInstance":                   {"aws_sagemaker_notebook_instance", "aws"},
	"aws:autoscaling:LaunchConfiguration":              {"aws_launch_configuration", "aws"},
	"aws:autoscaling:Group":                            {"aws_autoscaling_group", "aws"},
	"aws:sfn:StateMachine":                             {"aws_sfn_state_machine", "aws"},
	"aws:appsync:GraphQLApi":                           {"aws_appsync_graphql_api", "aws"},
	"aws:athena:Workgroup":                             {"aws_athena_workgroup", "aws"},
	"aws:ec2:SecurityGroupRule":                        {"aws_security_group_rule", "aws"},
	"aws:sagemaker:Domain":                             {"aws_sagemaker_domain", "aws"},
	"aws:ec2:VpcEndpoint":                              {"aws_vpc_endpoint", "aws"},
	"aws:kms:Grant":                                    {"aws_kms_grant", "aws"},
	"aws:dax:Cluster":                                  {"aws_dax_cluster", "aws"},
	"aws:kinesis:Stream":                               {"aws_kinesis_stream", "aws"},
	"aws:secretsmanager:SecretRotation":                {"aws_secretsmanager_secret_rotation", "aws"},
	"aws:secretsmanager:SecretPolicy":                  {"aws_secretsmanager_secret_policy", "aws"},
	"aws:lambda:CodeSigningConfig":                     {"aws_lambda_code_signing_config", "aws"},
	"aws:backup:VaultLockConfiguration":                {"aws_backup_vault_lock_configuration", "aws"},
	"aws:organizations:Organization":                   {"aws_organizations_organization", "aws"},
	"aws:glue:Job":                                     {"aws_glue_job", "aws"},
	"aws:emr:Cluster":                                  {"aws_emr_cluster", "aws"},
	"aws:securityhub:Account":                          {"aws_securityhub_account", "aws"},
	"aws:macie2:Account":                               {"aws_macie2_account", "aws"},
	"aws:bedrock:Guardrail":                            {"aws_bedrock_guardrail", "aws"},
	"aws:config:DeliveryChannel":                       {"aws_config_delivery_channel", "aws"},
	"aws:s3:AccountPublicAccessBlock":                  {"aws_s3_account_public_access_block", "aws"},
	"aws:s3:BucketLifecycleConfiguration":              {"aws_s3_bucket_lifecycle_configuration", "aws"},
	"aws:route53:HealthCheck":                          {"aws_route53_health_check", "aws"},
	"aws:dlm:LifecyclePolicy":                          {"aws_dlm_lifecycle_policy", "aws"},
	"aws:detective:Graph":                              {"aws_detective_graph", "aws"},
	"aws:codeartifact:Repository":                      {"aws_codeartifact_repository", "aws"},
	"aws:scheduler:Schedule":                           {"aws_scheduler_schedule", "aws"},
	"aws:batch:JobDefinition":                          {"aws_batch_job_definition", "aws"},
	"aws:events:Archive":                               {"aws_events_archive", "aws"},
	"aws:iam:UserLoginProfile":                         {"aws_iam_user_login_profile", "aws"},
	"azure-native:synapse:Workspace":                   {"azurerm_synapse_workspace", "azure"},
	"azure-native:network:SecurityRule":                {"azurerm_network_security_rule", "azure"},
	"azure-native:databricks:Workspace":                {"azurerm_databricks_workspace", "azure"},
	"azure-native:keyvault:Key":                        {"azurerm_key_vault_key", "azure"},
	"azure-native:keyvault:Secret":                     {"azurerm_key_vault_secret", "azure"},
	"azure-native:keyvault:Certificate":                {"azurerm_key_vault_certificate", "azure"},
	"azure-native:web:WebAppSlot":                      {"azurerm_app_service_slot", "azure"},
	"azure-native:dbformysql:Server":                   {"azurerm_mysql_server", "azure"},
	"azure-native:dbforpostgresql:Server":              {"azurerm_postgresql_server", "azure"},
	"azure-native:monitor:LogProfile":                  {"azurerm_monitor_log_profile", "azure"},
	"azure-native:eventgrid:Topic":                     {"azurerm_eventgrid_topic", "azure"},
	"azure-native:appconfiguration:ConfigurationStore": {"azurerm_app_configuration", "azure"},
	"azure-native:sql:ManagedInstance":                 {"azurerm_mssql_managed_instance", "azure"},
	"azure-native:network:Subnet":                      {"azurerm_subnet", "azure"},
	"azure-native:network:NetworkInterface":            {"azurerm_network_interface", "azure"},
	"azure-native:authorization:RoleDefinition":        {"azurerm_role_definition", "azure"},
	"azure-native:authorization:PolicyAssignment":      {"azurerm_policy_assignment", "azure"},
	"azure-native:containerregistry:Task":              {"azurerm_container_registry_task", "azure"},
	"azure-native:eventhub:EventHub":                   {"azurerm_eventhub", "azure"},
	"azure-native:servicebus:Queue":                    {"azurerm_servicebus_queue", "azure"},
	"gcp:cloudfunctionsv2:Function":                    {"google_cloudfunctions2_function", "gcp"},
	"gcp:logging:ProjectBucketConfig":                  {"google_logging_project_bucket_config", "gcp"},
	"gcp:compute:SSLPolicy":                            {"google_compute_ssl_policy", "gcp"},
	"gcp:cloudfunctions:FunctionIamMember":             {"google_cloudfunctions_function_iam_member", "gcp"},
	"gcp:cloudfunctions:FunctionIamBinding":            {"google_cloudfunctions_function_iam_binding", "gcp"},
	"gcp:cloudfunctions:FunctionIamPolicy":             {"google_cloudfunctions_function_iam_policy", "gcp"},
	"gcp:cloudfunctionsv2:FunctionIamMember":           {"google_cloudfunctions2_function_iam_member", "gcp"},
	"gcp:cloudfunctionsv2:FunctionIamBinding":          {"google_cloudfunctions2_function_iam_binding", "gcp"},
	"gcp:filestore:Instance":                           {"google_filestore_instance", "gcp"},
	"gcp:organizations:IAMMember":                      {"google_organization_iam_member", "gcp"},
	"gcp:organizations:IAMBinding":                     {"google_organization_iam_binding", "gcp"},
	"gcp:folder:IAMMember":                             {"google_folder_iam_member", "gcp"},
	"gcp:folder:IAMBinding":                            {"google_folder_iam_binding", "gcp"},
	"gcp:apigateway:ApiConfig":                         {"google_api_gateway_api_config", "gcp"},
	"gcp:cloudscheduler:Job":                           {"google_cloud_scheduler_job", "gcp"},
	"gcp:compute:VPNTunnel":                            {"google_compute_vpn_tunnel", "gcp"},
	"gcp:compute:RouterNat":                            {"google_compute_router_nat", "gcp"},
	"gcp:compute:Snapshot":                             {"google_compute_snapshot", "gcp"},
	"gcp:storage:BucketIAMPolicy":                      {"google_storage_bucket_iam_policy", "gcp"},
	"gcp:bigquery:DatasetIamMember":                    {"google_bigquery_dataset_iam_member", "gcp"},
	"gcp:bigquery:TableIamMember":                      {"google_bigquery_table_iam_member", "gcp"},
	"gcp:serviceaccount:IAMMember":                     {"google_service_account_iam_member", "gcp"},
	"gcp:pubsub:TopicIAMMember":                        {"google_pubsub_topic_iam_member", "gcp"},
	"gcp:pubsub:SubscriptionIAMMember":                 {"google_pubsub_subscription_iam_member", "gcp"},
	"gcp:cloudrun:ServiceIamMember":                    {"google_cloud_run_service_iam_member", "gcp"},
	"gcp:cloudrunv2:ServiceIamMember":                  {"google_cloud_run_v2_service_iam_member", "gcp"},
	"gcp:secretmanager:SecretIamMember":                {"google_secret_manager_secret_iam_member", "gcp"},
	"gcp:dns:RecordSet":                                {"google_dns_record_set", "gcp"},
	"gcp:memcache:Instance":                            {"google_memcache_instance", "gcp"},
}

// knownType reports whether the token has an explicit table entry.
func knownType(token string) bool {
	_, ok := pulumiTypeTable[token]
	return ok
}

// normalizeType maps a Pulumi type token to (canonical type, provider).
// Unknown tokens fall back to a sanitized derivation so the resource is
// still visible to the engine (named pulumi_<...>), with a warning.
func normalizeType(token string) (string, string) {
	if m, ok := pulumiTypeTable[token]; ok {
		return m.tfType, m.provider
	}
	provider := "pulumi"
	tfType := "pulumi_" + sanitizeToken(token)
	if parts := splitToken(token); len(parts) == 3 {
		switch parts[0] {
		case "aws":
			provider = "aws"
		case "azure-native", "azure":
			provider = "azure"
		case "gcp":
			provider = "gcp"
		}
	}
	return tfType, provider
}

// splitToken splits a type token on ':'.
func splitToken(token string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(token); i++ {
		if token[i] == ':' {
			parts = append(parts, token[start:i])
			start = i + 1
		}
	}
	parts = append(parts, token[start:])
	return parts
}

// sanitizeToken converts a type token to a safe lowercase identifier.
func sanitizeToken(token string) string {
	var b strings.Builder
	for _, r := range token {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(unicode.ToLower(r))
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}
