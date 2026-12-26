# Ce que lit l'État des lieux AWS

L'État des lieux AWS lit les réglages de votre compte et écrit un rapport. Il ne modifie rien et n'envoie rien à Secure Layer.

Il compte 51 points et fait 78 sortes d'appels à AWS, tous listés ci-dessous.

## La permission demandée

Donnez-lui la politique SecurityAudit d'AWS (`arn:aws:iam::aws:policy/SecurityAudit`), qui permet de lire les réglages, pas de les modifier.

Chaque commande reçoit aussi sa région et ces options : `--region <region> --output json --no-cli-pager --cli-read-timeout 20 --cli-connect-timeout 10`

## Avant les points

Ces appels lisent qui est connecté et quelles régions sont actives.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws sts get-caller-identity` | `sts:GetCallerIdentity` | une fois | AWS répond à cet appel pour toute identité connectée : aucune politique ne l'accorde ni ne le refuse. |
| `aws account list-regions --region-opt-status-contains ENABLED ENABLED_BY_DEFAULT` | `account:ListRegions` | une fois |  |

## Les points, un par un

### `SL-ACCESS-001` L'utilisateur root a un dispositif MFA et aucune clé d'accès

Pourquoi : L'utilisateur root peut tout faire dans le compte, y compris le fermer. Une seconde étape à la connexion et aucune clé d'accès durable gardent ce pouvoir entre les mains des personnes que vous avez choisies.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST, du CERT-FR et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam get-account-summary` | `iam:GetAccountSummary` | une fois |  |

### `SL-ACCESS-002` Aucune clé d'accès active n'a plus de 90 jours ou n'a jamais servi

Pourquoi : Une clé d'accès durable fonctionne de partout tant que personne ne la désactive. Les clés anciennes et celles qui ne servent à rien sont celles qu'une équipe oublie : ce sont les premières à ranger.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | une fois | Il demande à IAM de préparer le rapport que l'appel suivant lit. Il ne change rien dans le compte, et SecurityAudit l'accorde. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | une fois |  |

### `SL-ACCESS-003` Chaque utilisateur IAM qui se connecte à la console a un dispositif MFA

Pourquoi : Un mot de passe seul se devine, se réutilise ou se fait voler par un faux site. Avec une seconde étape à la connexion, un mot de passe volé ne suffit plus pour entrer dans le compte.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | une fois | Il demande à IAM de préparer le rapport que l'appel suivant lit. Il ne change rien dans le compte, et SecurityAudit l'accorde. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | une fois |  |

### `SL-ACCESS-004` Au plus 3 utilisateurs IAM sont administrateurs, et aucun n'est un script ni un outil de déploiement

Pourquoi : Un administrateur peut tout faire dans le compte : chacun est un identifiant de plus qui, volé, ouvre tout. Un script ou un outil de déploiement est plus risqué encore, car sa clé d'accès reste valable jusqu'à ce qu'on la désactive et elle est souvent copiée dans plusieurs outils. Cette liste ne montre que les utilisateurs qui ont la politique AdministratorAccess d'AWS : quelqu'un qui obtient tous les droits autrement n'y figure pas.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST, du CERT-FR et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess` | `iam:ListEntitiesForPolicy` | une fois |  |
| `aws iam get-group --group-name {item.GroupName}` | `iam:GetGroup` | par groupe qui détient la politique |  |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | une fois | Il demande à IAM de préparer le rapport que l'appel suivant lit. Il ne change rien dans le compte, et SecurityAudit l'accorde. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | une fois |  |

### `SL-ACCESS-005` L'utilisateur root n'a pas servi ces 7 derniers jours

Pourquoi : L'utilisateur root a tous les droits, rien ne permet de les limiter et il peut fermer le compte. Si plusieurs personnes s'en servent, on ne sait plus qui a fait quoi. AWS conseille de le garder pour les quelques tâches que lui seul peut faire. Si vous venez de faire l'une de ces tâches, ce point disparaît de lui-même après 7 jours.

Ce point s'appuie sur les guides de sécurité d'AWS et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | une fois | Il demande à IAM de préparer le rapport que l'appel suivant lit. Il ne change rien dans le compte, et SecurityAudit l'accorde. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | une fois |  |

### `SL-EXPOSE-001` Les buckets S3 sont protégés contre une ouverture sur Internet

Pourquoi : Quand Block Public Access est activé sur tout le compte, ouvrir un bucket devient un choix délibéré plutôt qu'un oubli. Sans lui, un bucket rendu public est lisible par quiconque trouve son adresse.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST, du CERT-FR et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws s3control get-public-access-block --account-id {account_id}` | `s3:GetAccountPublicAccessBlock` | une fois |  |
| `aws s3api list-buckets` | `s3:ListAllMyBuckets` | une fois | seulement si `s3.account_public_access_block` ne montre pas tous ces réglages actifs : `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets` |
| `aws s3api get-bucket-policy-status --bucket {item.Name}` | `s3:GetBucketPolicyStatus` | par bucket |  |

### `SL-EXPOSE-002` Aucun port d'administration ou de base de données n'est ouvert à tout Internet

Pourquoi : Des robots cherchent en continu les accès SSH, RDP et les bases de données ouverts à tous. Le mot de passe devient alors votre seul rempart.

Ce que ce point lit : Le script vérifie les ports 22, 3389, 3306, 5432, 1433, 1521, 6379, 11211, 27017, 9200, ainsi que toute règle qui ouvre tous les ports. Une règle qui n'ouvre que le web au public ne compte pas.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST, du CERT-FR et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws ec2 describe-security-group-rules` | `ec2:DescribeSecurityGroupRules` | par région active |  |

### `SL-EXPOSE-003` Aucune base de données n'est réglée pour être joignable depuis Internet

Pourquoi : Une base avec l'accès public activé reçoit une adresse publique : il ne reste plus que son groupe de sécurité et son mot de passe entre vos données et Internet. Une base qui sert une application n'a besoin d'être joignable que depuis cette application.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST, du CERT-FR et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | par région active |  |

### `SL-EXPOSE-004` Aucune copie de disque, de machine ou de base de données n'est rendue publique

Pourquoi : Un instantané de disque, une image de machine (AMI) ou un instantané de base de données rendu public peut être copié par n'importe quel compte AWS, avec toutes les données qu'il contient. C'est une fuite complète, et elle ne laisse aucune trace chez vous.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST, du CERT-FR et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws ec2 describe-snapshots --owner-ids self --restorable-by-user-ids all` | `ec2:DescribeSnapshots` | par région active |  |
| `aws ec2 describe-images --owners self --executable-users all` | `ec2:DescribeImages` | par région active |  |
| `aws rds describe-db-snapshots --snapshot-type manual` | `rds:DescribeDBSnapshots` | par région active |  |
| `aws rds describe-db-snapshot-attributes --db-snapshot-identifier {item.DBSnapshotIdentifier}` | `rds:DescribeDBSnapshotAttributes` | par instantané manuel de base de données |  |
| `aws rds describe-db-cluster-snapshots --snapshot-type manual` | `rds:DescribeDBClusterSnapshots` | par région active |  |
| `aws rds describe-db-cluster-snapshot-attributes --db-cluster-snapshot-identifier {item.DBClusterSnapshotIdentifier}` | `rds:DescribeDBClusterSnapshotAttributes` | par instantané manuel de cluster |  |

### `SL-NOTICE-001` CloudTrail enregistre l'activité dans chaque région active

Pourquoi : CloudTrail est le journal de qui a fait quoi dans le compte. Avec un journal de suivi actif qui couvre toutes les régions, une question sur le mois dernier a une réponse.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws cloudtrail describe-trails` | `cloudtrail:DescribeTrails` | une fois |  |
| `aws cloudtrail get-trail-status --name {item.TrailARN}` | `cloudtrail:GetTrailStatus` | par journal de suivi, dans sa région d'origine |  |

### `SL-RECOVER-001` Chaque base de données a des sauvegardes

Pourquoi : Une sauvegarde transforme une table supprimée ou une migration ratée en une courte interruption. Une base dont les sauvegardes automatiques sont coupées n'a rien vers quoi revenir.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST, du CERT-FR et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | par région active |  |
| `aws rds describe-db-clusters` | `rds:DescribeDBClusters` | par région active |  |
| `aws backup list-protected-resources` | `backup:ListProtectedResources` | par région active |  |

### `SL-NOTICE-002` GuardDuty est activé dans chaque région active

Pourquoi : GuardDuty lit l'activité de votre compte et signale un résultat quand quelque chose sort de l'ordinaire : une clé utilisée depuis un endroit inhabituel, une instance qui échange avec une adresse connue pour être malveillante. Il fonctionne région par région : une région où il est désactivé est une région où rien n'est signalé.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws guardduty list-detectors` | `guardduty:ListDetectors` | par région active |  |
| `aws guardduty get-detector --detector-id {item}` | `guardduty:GetDetector` | par détecteur | Garde seulement `Status`, `Features[].Name`, `Features[].Status` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-NOTICE-003` Les résultats GuardDuty déclenchent une alerte dans chaque région où GuardDuty est activé

Pourquoi : Un résultat que personne ne consulte reste sans effet. Une règle EventBridge peut transmettre chaque résultat à une liste de diffusion, à un canal de discussion ou à un outil de tickets.

Ce que ce point lit : Le script vérifie qu'une telle règle existe sur le bus d'événements par défaut et qu'elle a une cible. Il ne sait pas si quelqu'un lit les messages reçus, et il ne voit ni les règles des autres bus d'événements, ni celles du compte administrateur GuardDuty de votre organisation. Dans un compte membre d'une organisation, la règle se trouve le plus souvent dans ce compte administrateur. Dans une région où GuardDuty n'est pas activé, le script ne demande aucune règle : c'est la ligne sur l'activation de GuardDuty qui demande de l'activer dans cette région.

Ce point s'appuie sur les guides de sécurité d'AWS et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws events list-rules` | `events:ListRules` | par région active |  |
| `aws events list-targets-by-rule --rule {item.Name}` | `events:ListTargetsByRule` | par règle | Seulement pour les éléments dont `EventPattern` nomme `aws.guardduty` comme `source`. Garde seulement `Targets[].Arn` : le reste de la réponse est retiré avant d'être écrit. |
| `aws guardduty list-detectors` | `guardduty:ListDetectors` | par région active |  |
| `aws guardduty get-administrator-account --detector-id {item}` | `guardduty:GetAdministratorAccount` | par détecteur | Garde seulement `Administrator.RelationshipStatus` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-NOTICE-004` AWS a un contact de sécurité pour le compte

Pourquoi : Quand AWS repère un problème, une clé divulguée par exemple, il écrit à ce contact. Sans lui, le message arrive seulement à l'adresse de l'utilisateur root.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws account get-alternate-contact --alternate-contact-type SECURITY` | `account:GetAlternateContact` | une fois | Garde seulement `AlternateContact.AlternateContactType` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-RECOVER-002` Chaque table DynamoDB peut revenir à un instant passé

Pourquoi : La reprise ponctuelle (PITR) garde une sauvegarde continue d'une table DynamoDB : une écriture ratée ou un élément supprimé se défait en revenant à la seconde d'avant. Une table sans elle n'a que les sauvegardes que quelqu'un a pensé à faire.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws dynamodb list-tables` | `dynamodb:ListTables` | par région active |  |
| `aws dynamodb describe-continuous-backups --table-name {item}` | `dynamodb:DescribeContinuousBackups` | par table |  |

### `SL-BILL-001` Un budget sur toute la facture envoie une alerte sur les dépenses réelles

Pourquoi : Une alerte de budget sur les dépenses réelles vous prévient, en cours de mois, que la facture a dépassé une limite que vous avez choisie, sans attendre qu'elle arrive. Seul un budget de coût sans filtre, sur la vue de facturation principale, suit toute la facture.

Ce que ce point lit : Le script vérifie seulement qu'un budget sur toute la facture a cette alerte, et ne lit jamais les montants ni les valeurs des filtres.

Ce point s'appuie sur les guides de sécurité d'AWS.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws budgets describe-budget-notifications-for-account --account-id {account_id}` | `budgets:ViewBudget` | une fois | Garde seulement `BudgetNotificationsForAccount[].BudgetName`, `BudgetNotificationsForAccount[].Notifications[].NotificationType` : le reste de la réponse est retiré avant d'être écrit. Cette lecture est accordée par budgets:ViewBudget, une action que la référence des autorisations AWS classe en lecture. |
| `aws budgets describe-budgets --account-id {account_id} --show-filter-expression` | `budgets:ViewBudget` | une fois | Garde seulement `Budgets[].BudgetName`, `Budgets[].BudgetType`, `Budgets[].CostFilters{}`, `Budgets[].BillingViewArn`, `Budgets[].Metrics`, `Budgets[].SpendAttributions`, `Budgets[].BudgetLimitDimensions?`, `Budgets[].FilterExpression.Dimensions.Key`, `Budgets[].FilterExpression.Not.Dimensions.Key`, `Budgets[].FilterExpression.And[].Dimensions.Key`, `Budgets[].FilterExpression.And[].Not.Dimensions.Key`, `Budgets[].FilterExpression.Or[].Dimensions.Key`, `Budgets[].FilterExpression.Or[].Not.Dimensions.Key`, `Budgets[].FilterExpression.Not.And[].Dimensions.Key`, `Budgets[].FilterExpression.Not.Or[].Dimensions.Key` : le reste de la réponse est retiré avant d'être écrit. Cette lecture est accordée par budgets:ViewBudget, une action que la référence des autorisations AWS classe en lecture. |

SecurityAudit n'accorde pas `budgets:ViewBudget`. Avec cette seule politique, le rapport ne peut pas se prononcer sur ce point, et il indique où le vérifier dans la console AWS.

### `SL-BILL-002` Un moniteur d'anomalies de coûts prévient quelqu'un

Pourquoi : La détection des anomalies de coûts apprend ce que vous dépensez d'habitude et signale un écart, une instance de test oubliée ou une clé utilisée pour lancer des machines par exemple. Un abonnement aux alertes, rattaché au moniteur, envoie l'alerte à une personne.

Ce que ce point lit : Le script vérifie seulement qu'un moniteur et un destinataire existent, et ne lit jamais les montants.

Ce point s'appuie sur les guides de sécurité d'AWS.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws ce get-anomaly-monitors` | `ce:GetAnomalyMonitors` | une fois | Garde seulement `AnomalyMonitors[].MonitorArn` : le reste de la réponse est retiré avant d'être écrit. |
| `aws ce get-anomaly-subscriptions` | `ce:GetAnomalySubscriptions` | une fois | Garde seulement `AnomalySubscriptions[].MonitorArnList`, `AnomalySubscriptions[].Subscribers[].Status` : le reste de la réponse est retiré avant d'être écrit. |

SecurityAudit n'accorde pas `ce:GetAnomalyMonitors`, `ce:GetAnomalySubscriptions`. Avec cette seule politique, le rapport ne peut pas se prononcer sur ce point, et il indique où le vérifier dans la console AWS.

### `SL-ACCESS-006` IAM Access Analyzer analyse les accès externes dans chaque région active

Pourquoi : Ce service gratuit liste tout ce qu'une personne extérieure à votre compte peut atteindre : buckets, rôles, clés de chiffrement, files d'attente. Sans lui, un partage fait par erreur passe inaperçu.

Ce point s'appuie sur les guides de sécurité d'AWS et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws accessanalyzer list-analyzers` | `access-analyzer:ListAnalyzers` | par région active | Garde seulement `analyzers[].type`, `analyzers[].status` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-ACCESS-007` Aucun utilisateur IAM ne garde un mot de passe ou une clé d'accès inutilisés depuis 90 jours

Pourquoi : Un mot de passe ou une clé d'accès qui n'a pas servi depuis 90 jours appartient le plus souvent à une personne partie ou à un outil arrêté. Il donne pourtant toujours accès au compte, et si un inconnu venait à s'en servir, personne ne s'en apercevrait.

Ce que ce point lit : Un mot de passe ou une clé qui n'a jamais servi est compté à partir du jour de sa création.

Ce point s'appuie sur les guides de sécurité d'AWS et du NIST.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | une fois | Il demande à IAM de préparer le rapport que l'appel suivant lit. Il ne change rien dans le compte, et SecurityAudit l'accorde. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | une fois |  |

### `SL-EXPOSE-005` Chaque instance EC2 impose IMDSv2 pour son service de métadonnées

Pourquoi : Chaque instance EC2 dispose d'un service de métadonnées qui lui fournit ses identifiants AWS temporaires. Avec la première version, IMDSv1, une seule requête suffit pour les lire, si bien qu'une application web qu'un attaquant amène à appeler l'adresse de son choix les lui livre. IMDSv2 exige d'abord un token de session, ce qui bloque cette attaque.

Ce point s'appuie sur les guides de sécurité d'AWS et du NIST.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws ec2 describe-instances` | `ec2:DescribeInstances` | par région active | Garde seulement `Reservations[].Instances[].InstanceId`, `Reservations[].Instances[].State.Name`, `Reservations[].Instances[].MetadataOptions.HttpEndpoint`, `Reservations[].Instances[].MetadataOptions.HttpTokens`, `Reservations[].Instances[].PublicIpAddress?` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-EXPOSE-006` Les nouveaux volumes EBS sont chiffrés par défaut dans chaque région active

Pourquoi : Aujourd'hui, un nouveau volume n'est chiffré que si la personne qui le crée y pense. Une fois ce réglage activé, chaque nouveau volume l'est d'office.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST, du CERT-FR et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws ec2 get-ebs-encryption-by-default` | `ec2:GetEbsEncryptionByDefault` | par région active | Garde seulement `EbsEncryptionByDefault` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-EXPOSE-007` Aucune file d'attente SQS ni aucune rubrique SNS n'est ouverte à tout le monde

Pourquoi : Une file d'attente ou une rubrique dont la politique d'accès autorise tout le monde peut être utilisée depuis n'importe quel compte AWS. Un inconnu peut alors lire les messages d'une file, en envoyer de faux, ou s'abonner à une rubrique et recevoir ce que vos systèmes publient.

Ce que ce point lit : Le script lit seulement la politique d'accès, jamais un message. Une instruction qui autorise tout le monde est considérée comme ouverte, sauf si une condition la limite à un compte, une organisation, une ressource ou un réseau précis.

Ce point s'appuie sur les guides de sécurité d'AWS et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws sqs list-queues` | `sqs:ListQueues` | par région active |  |
| `aws sqs get-queue-attributes --queue-url {item} --attribute-names Policy` | `sqs:GetQueueAttributes` | par file d'attente | Garde seulement `Attributes.Policy` : le reste de la réponse est retiré avant d'être écrit. |
| `aws sns list-topics` | `sns:ListTopics` | par région active |  |
| `aws sns get-topic-attributes --topic-arn {item.TopicArn}` | `sns:GetTopicAttributes` | par rubrique | Garde seulement `Attributes.Policy` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-NOTICE-005` Aucun résultat GuardDuty de gravité élevée ou critique n'est resté ouvert

Pourquoi : GuardDuty signale ainsi qu'une de vos ressources est probablement utilisée par quelqu'un d'autre. Une alerte reste ouverte tant que personne ne l'a traitée et archivée.

Ce que ce point lit : Le script lit seulement la référence de ces résultats et les compte, sans jamais lire leur contenu.

Ce point s'appuie sur les guides de sécurité d'AWS et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws guardduty list-detectors` | `guardduty:ListDetectors` | par région active |  |
| `aws guardduty list-findings --detector-id {item} --finding-criteria {"Criterion":{"severity":{"Gte":7},"service.archived":{"Eq":["false"]}}}` | `guardduty:ListFindings` | par détecteur | Garde seulement `FindingIds[]` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-NOTICE-006` Un contact de facturation et un contact des opérations sont définis

Pourquoi : AWS écrit au contact de facturation quand un paiement échoue, et au contact des opérations quand une maintenance ou une panne touche vos ressources. Sans eux, ces messages arrivent seulement à l'adresse de l'utilisateur root, que souvent une seule personne lit.

Ce que ce point lit : Le script regarde seulement si chaque contact existe, jamais de qui il s'agit.

Ce point s'appuie sur les guides de sécurité d'AWS et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws account get-alternate-contact --alternate-contact-type BILLING` | `account:GetAlternateContact` | une fois | Garde seulement `AlternateContact.AlternateContactType` : le reste de la réponse est retiré avant d'être écrit. |
| `aws account get-alternate-contact --alternate-contact-type OPERATIONS` | `account:GetAlternateContact` | une fois | Garde seulement `AlternateContact.AlternateContactType` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-RECOVER-003` AWS Backup a un plan de sauvegarde et détient des sauvegardes

Pourquoi : Un plan de sauvegarde définit en un seul endroit ce qui est sauvegardé, à quelle fréquence, et combien de temps chaque sauvegarde est conservée. Sans plan, chaque service garde ses propres sauvegardes avec ses propres réglages, et une base ou un disque ajouté plus tard est vite oublié. Un plan qui n'a produit aucune sauvegarde ne protège encore rien.

Ce que ce point lit : Le script vérifie qu'un plan existe et qu'AWS Backup détient au moins une sauvegarde. Il ne lit pas lesquelles de vos ressources le plan couvre.

Ce point s'appuie sur les guides de sécurité d'AWS et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws backup list-backup-plans` | `backup:ListBackupPlans` | par région active | Garde seulement `BackupPlansList[].BackupPlanId` : le reste de la réponse est retiré avant d'être écrit. |
| `aws backup list-protected-resources` | `backup:ListProtectedResources` | par région active |  |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | par région active |  |
| `aws rds describe-db-clusters` | `rds:DescribeDBClusters` | par région active |  |
| `aws dynamodb list-tables` | `dynamodb:ListTables` | par région active |  |

### `SL-RECOVER-005` AWS Backup a fait une sauvegarde au cours des 8 derniers jours

Pourquoi : Un plan peut cesser de produire des sauvegardes sans que personne ne s'en aperçoive : un rôle perd une permission, une ressource change de balise, une tâche échoue nuit après nuit. Les sauvegardes que vous détenez vieillissent alors chaque jour, et une restauration ramène des données anciennes.

Ce que ce point lit : Le script lit la date de la dernière sauvegarde qu'AWS Backup détient pour chaque ressource et garde la plus récente. Il ne dit pas que chaque ressource a une sauvegarde récente.

Ce point s'appuie sur les guides de sécurité d'AWS.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws backup list-protected-resources` | `backup:ListProtectedResources` | par région active |  |

### `SL-RECOVER-004` Chaque coffre-fort de sauvegarde utilisé est verrouillé, ou ses sauvegardes sont copiées ailleurs

Pourquoi : Un attaquant entré dans le compte, ou un script lancé par erreur, peut supprimer les sauvegardes en même temps que les données qu'elles protègent. Le verrouillage d'un coffre-fort empêche quiconque de supprimer ses sauvegardes avant la fin de leur durée de conservation. Une copie dans une autre région ou un autre compte survit à la perte de la première.

Ce que ce point lit : Pour chaque coffre-fort qui contient des sauvegardes, le script regarde s'il est verrouillé et si un plan copie ce qu'il y range vers une autre région ou un autre compte.

Ce point s'appuie sur les guides de sécurité d'AWS et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws backup list-backup-vaults` | `backup:ListBackupVaults` | par région active | Garde seulement `BackupVaultList[].BackupVaultName`, `BackupVaultList[].BackupVaultArn`, `BackupVaultList[].NumberOfRecoveryPoints`, `BackupVaultList[].Locked`, `BackupVaultList[].VaultType` : le reste de la réponse est retiré avant d'être écrit. |
| `aws backup list-backup-plans` | `backup:ListBackupPlans` | par région active | Garde seulement `BackupPlansList[].BackupPlanId` : le reste de la réponse est retiré avant d'être écrit. |
| `aws backup get-backup-plan --backup-plan-id {item.BackupPlanId}` | `backup:GetBackupPlan` | par plan de sauvegarde | Garde seulement `BackupPlan.Rules[].TargetBackupVaultName`, `BackupPlan.Rules[].CopyActions[].DestinationBackupVaultArn` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-RECOVER-006` La protection contre la suppression est activée sur chaque base de données RDS et chaque cluster Aurora

Pourquoi : Sans protection contre la suppression, une seule commande ou un seul clic supprime une base de données RDS ou un cluster Aurora, et un script lancé sur le mauvais compte suffit. Quand elle est activée, AWS refuse la suppression tant que quelqu'un n'a pas d'abord retiré la protection, ce qui laisse le temps de voir l'erreur. Elle ne coûte rien et ne change rien d'autre à leur fonctionnement.

Ce point s'appuie sur les guides de sécurité d'AWS et du NIST.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | par région active |  |
| `aws rds describe-db-clusters` | `rds:DescribeDBClusters` | par région active |  |

### `SL-RECOVER-007` Chaque bucket S3 conserve les versions précédentes de ses fichiers

Pourquoi : Sans gestion des versions, un fichier écrasé ou supprimé dans un bucket est perdu. Avec elle, S3 conserve la version précédente, et une suppression due à une erreur, à un programme défectueux ou à un rançongiciel peut être annulée.

Ce que ce point lit : Le script lit le réglage de gestion des versions de chaque bucket, jamais un fichier. Il ne sait pas distinguer un bucket dont vous pourriez reproduire le contenu, des journaux ou des fichiers de compilation par exemple, d'un bucket dont le contenu est irremplaçable.

Ce point s'appuie sur les guides de sécurité d'AWS et du NIST.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws s3api list-buckets` | `s3:ListAllMyBuckets` | une fois | Garde seulement `Buckets[].Name` : le reste de la réponse est retiré avant d'être écrit. |
| `aws s3api get-bucket-versioning --bucket {item.Name}` | `s3:GetBucketVersioning` | par bucket | Garde seulement `Status` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-EXPOSE-015` Vos bases de données, clusters Kubernetes, caches et moteurs de recherche sont encore sous support standard d'AWS

Pourquoi : AWS assure le support de chaque version d'un moteur de base de données, de Kubernetes, de cache ou de recherche jusqu'à une date qu'il publie. Passé cette date, les correctifs de sécurité arrivent tard ou plus du tout, AWS facture un support étendu pour certains services, puis finit par mettre le moteur à niveau de lui-même, à une date que vous n'avez pas choisie.

Ce que ce point lit : La version de chaque moteur est comparée aux dates de fin de support publiées par AWS et livrées avec le script, qui ne va pas les chercher au moment où il s'exécute. Le tableau couvre aussi RDS pour Oracle, SQL Server et Db2, Neptune et DocumentDB. AWS arrête RDS Custom pour Oracle le 31 mars 2027, quelle que soit la version : ces bases ne sont donc jamais comptées comme prises en charge. RDS Custom pour SQL Server et les caches ElastiCache Serverless ne sont pas jugés, car AWS ne publie aucune date de fin de support pour eux. Une version absente du tableau n'est jamais comptée comme prise en charge.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST, du CERT-FR et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | par région active |  |
| `aws rds describe-db-clusters` | `rds:DescribeDBClusters` | par région active |  |
| `aws eks list-clusters` | `eks:ListClusters` | par région active |  |
| `aws eks describe-cluster --name {item}` | `eks:DescribeCluster` | par cluster | Garde seulement `cluster.name`, `cluster.version`, `cluster.resourcesVpcConfig.endpointPublicAccess` : le reste de la réponse est retiré avant d'être écrit. |
| `aws elasticache describe-cache-clusters` | `elasticache:DescribeCacheClusters` | par région active | Garde seulement `CacheClusters[].CacheClusterId`, `CacheClusters[].ReplicationGroupId`, `CacheClusters[].Engine`, `CacheClusters[].EngineVersion` : le reste de la réponse est retiré avant d'être écrit. |
| `aws opensearch list-domain-names` | `es:ListDomainNames` | par région active | Garde seulement `DomainNames[].DomainName` : le reste de la réponse est retiré avant d'être écrit. |
| `aws opensearch describe-domain --domain-name {item.DomainName}` | `es:DescribeDomain` | par domaine de recherche | Garde seulement `DomainStatus.DomainName`, `DomainStatus.EngineVersion`, `DomainStatus.VPCOptions.VPCId` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-ACCESS-008` La politique de mot de passe IAM exige au moins 14 caractères

Pourquoi : Les utilisateurs IAM qui se connectent à la console choisissent eux-mêmes leur mot de passe. Sans politique de mot de passe définie pour le compte, AWS applique sa règle par défaut, qui accepte des mots de passe plus courts que 14 caractères. Un mot de passe court se devine, ou a déjà fuité depuis un autre site où la même personne l'utilisait.

Ce que ce point lit : Ce point ne compte que si des utilisateurs IAM ont un mot de passe pour la console.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | une fois | Il demande à IAM de préparer le rapport que l'appel suivant lit. Il ne change rien dans le compte, et SecurityAudit l'accorde. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | une fois |  |
| `aws iam get-account-password-policy` | `iam:GetAccountPasswordPolicy` | une fois | Garde seulement `PasswordPolicy.MinimumPasswordLength` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-ACCESS-009` Les personnes se connectent par IAM Identity Center ou un fournisseur d'identité, et au plus 1 utilisateur IAM garde un mot de passe pour la console

Pourquoi : Un utilisateur IAM doté d'un mot de passe pour la console est un compte de plus à créer, à protéger et à fermer à la main quand la personne s'en va. Avec IAM Identity Center ou le fournisseur d'identité de votre entreprise, chacun se connecte avec son compte professionnel habituel, reçoit des identifiants temporaires et perd son accès le jour où ce compte est fermé. AWS recommande de garder un utilisateur IAM de secours, pour le jour où le fournisseur d'identité est injoignable.

Ce que ce point lit : L'État des lieux compte les utilisateurs IAM qui ont un mot de passe pour la console et cherche dans le compte une instance IAM Identity Center ou un fournisseur d'identité SAML. Il ne peut pas dire qui passe réellement par là.

Ce point s'appuie sur les guides de sécurité d'AWS.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | une fois | Il demande à IAM de préparer le rapport que l'appel suivant lit. Il ne change rien dans le compte, et SecurityAudit l'accorde. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | une fois |  |
| `aws iam list-saml-providers` | `iam:ListSAMLProviders` | une fois | Garde seulement `SAMLProviderList[].CreateDate` : le reste de la réponse est retiré avant d'être écrit. |
| `aws sso-admin list-instances` | `sso:ListInstances` | par région active | Garde seulement `Instances[].Status` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-ACCESS-010` L'utilisateur root confirme sa connexion par une clé de sécurité, une passkey ou un token matériel, pas par une application d'authentification

Pourquoi : Une fausse page de connexion peut recueillir les codes d'une application d'authentification, alors qu'une clé de sécurité ou une passkey ne répond qu'à la vraie page de connexion d'AWS. L'utilisateur root peut tout faire dans le compte, y compris le fermer, et c'est donc pour lui que cet hameçonnage coûte le plus cher. Le secret d'une application se trouve aussi sur un téléphone que l'on remplace, que l'on sauvegarde et que l'on perd.

Ce que ce point lit : AWS Security Hub demande un dispositif matériel pour l'utilisateur root.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam get-account-summary` | `iam:GetAccountSummary` | une fois |  |
| `aws iam list-virtual-mfa-devices --assignment-status Assigned` | `iam:ListVirtualMFADevices` | une fois | Garde seulement `VirtualMFADevices[].User.Arn` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-ACCESS-011` Aucun rôle qu'une machine ou une fonction peut endosser ne détient AdministratorAccess

Pourquoi : Un serveur, un conteneur ou une fonction s'exécute avec les droits de son rôle. Si ce rôle détient AdministratorAccess, une faille dans l'application suffit à un attaquant pour prendre tout le compte, car le code peut demander à AWS les identifiants du rôle.

Ce que ce point lit : L'État des lieux lit les rôles qui détiennent la politique AdministratorAccess d'AWS et regarde qui peut endosser chacun d'eux. Il ne lit pas les politiques écrites par vos soins qui accordent autant de droits.

Ce point s'appuie sur les guides de sécurité d'AWS et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess --entity-filter Role` | `iam:ListEntitiesForPolicy` | une fois | Garde seulement `PolicyRoles[].RoleName` : le reste de la réponse est retiré avant d'être écrit. |
| `aws iam list-roles` | `iam:ListRoles` | une fois | Garde seulement `Roles[].RoleName`, `Roles[].AssumeRolePolicyDocument.Statement[].Effect`, `Roles[].AssumeRolePolicyDocument.Statement[].Action`, `Roles[].AssumeRolePolicyDocument.Statement[].Principal.AWS`, `Roles[].AssumeRolePolicyDocument.Statement[].Principal.Service`, `Roles[].AssumeRolePolicyDocument.Statement[].Principal.Federated`, `Roles[].AssumeRolePolicyDocument.Statement[].Condition.StringEquals{}`, `Roles[].AssumeRolePolicyDocument.Statement[].Condition.StringLike{}`, `Roles[].AssumeRolePolicyDocument.Statement[].Condition.Null{}` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-ACCESS-012` Chaque rôle qu'un autre compte AWS peut endosser exige un ID externe, ou est limité à votre organisation

Pourquoi : Un prestataire qui surveille ou gère votre compte passe par un rôle que son compte AWS est autorisé à endosser. Ce prestataire utilise le même compte pour tous ses clients. Sans ID externe, un autre de ses clients qui apprend le nom de votre rôle peut demander à l'outil du prestataire d'agir dans votre compte. L'ID externe est une valeur que le prestataire vous donne et que son outil doit présenter à chaque fois.

Ce que ce point lit : L'État des lieux laisse de côté le rôle qu'utilise le compte de gestion de votre propre organisation. Il laisse aussi de côté les rôles de déploiement créés dans votre compte par la commande cdk bootstrap, pour le compte que vous avez désigné.

Ce point s'appuie sur les guides de sécurité d'AWS et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam list-roles` | `iam:ListRoles` | une fois | Garde seulement `Roles[].RoleName`, `Roles[].AssumeRolePolicyDocument.Statement[].Effect`, `Roles[].AssumeRolePolicyDocument.Statement[].Action`, `Roles[].AssumeRolePolicyDocument.Statement[].Principal.AWS`, `Roles[].AssumeRolePolicyDocument.Statement[].Principal.Service`, `Roles[].AssumeRolePolicyDocument.Statement[].Principal.Federated`, `Roles[].AssumeRolePolicyDocument.Statement[].Condition.StringEquals{}`, `Roles[].AssumeRolePolicyDocument.Statement[].Condition.StringLike{}`, `Roles[].AssumeRolePolicyDocument.Statement[].Condition.Null{}` : le reste de la réponse est retiré avant d'être écrit. |
| `aws organizations describe-organization` | `organizations:DescribeOrganization` | une fois | Garde seulement `Organization.MasterAccountId` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-ACCESS-013` Aucun utilisateur IAM ne sert seulement à détenir une clé d'accès, sans mot de passe pour la console

Pourquoi : Un utilisateur IAM sans mot de passe pour la console et doté d'une clé d'accès active est un outil : une chaîne de déploiement, un script, un serveur hors d'AWS. Sa clé n'expire jamais et se trouve dans un fichier de configuration ou dans les secrets d'un autre service, d'où elle peut être copiée. Un rôle donne au même outil des identifiants qui durent une heure environ et se renouvellent seuls.

Ce que ce point lit : L'État des lieux constate que la clé existe. Il ne peut pas dire de quel outil il s'agit, ni si celui-ci pourrait utiliser un rôle.

Ce point s'appuie sur les guides de sécurité d'AWS.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam generate-credential-report` | `iam:GenerateCredentialReport` | une fois | Il demande à IAM de préparer le rapport que l'appel suivant lit. Il ne change rien dans le compte, et SecurityAudit l'accorde. |
| `aws iam get-credential-report` | `iam:GetCredentialReport` | une fois |  |

### `SL-ACCESS-014` Le compte de gestion de l'organisation n'héberge aucune instance EC2 ni aucune base de données RDS

Pourquoi : Le compte de gestion paie pour tous les comptes de l'organisation et peut créer, fermer ou prendre la main sur chacun d'eux. Les garde-fous qu'une organisation impose à ses comptes membres ne s'appliquent pas à lui. Une faille dans une application qui s'y exécute suffit pour atteindre toute l'organisation. AWS recommande de réserver le compte de gestion à l'administration de l'organisation et de placer chaque application dans un compte membre.

Ce que ce point lit : L'État des lieux y cherche uniquement des instances EC2 et des bases de données RDS.

Ce point s'appuie sur les guides de sécurité d'AWS.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws organizations describe-organization` | `organizations:DescribeOrganization` | une fois | Garde seulement `Organization.MasterAccountId` : le reste de la réponse est retiré avant d'être écrit. |
| `aws ec2 describe-instances` | `ec2:DescribeInstances` | par région active | Garde seulement `Reservations[].Instances[].InstanceId`, `Reservations[].Instances[].State.Name`, `Reservations[].Instances[].MetadataOptions.HttpEndpoint`, `Reservations[].Instances[].MetadataOptions.HttpTokens`, `Reservations[].Instances[].PublicIpAddress?` : le reste de la réponse est retiré avant d'être écrit. |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | par région active |  |

### `SL-ACCESS-015` Le compte fait partie d'une organisation AWS qui compte plus d'un compte

Pourquoi : Avec un seul compte, la production, les tests et les essais partagent les mêmes droits et les mêmes données. Une erreur dans un test, ou une clé qui fuit depuis un essai, atteint la production. Des comptes séparés sont la cloison la plus solide qu'offre AWS. Ce qui se passe dans l'un ne touche pas l'autre sans votre accord. Une organisation regroupe les comptes sous une seule facture et permet de fixer des règles pour tous.

Ce que ce point lit : L'État des lieux voit si l'organisation compte plus d'un compte. Il ne voit pas à quoi sert chacun.

Ce point s'appuie sur les guides de sécurité d'AWS et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws organizations describe-organization` | `organizations:DescribeOrganization` | une fois | Garde seulement `Organization.MasterAccountId` : le reste de la réponse est retiré avant d'être écrit. |
| `aws organizations list-accounts` | `organizations:ListAccounts` | une fois | La commande n'est pas lancée si `organizations.organization` montre que ce compte n'est pas le compte de gestion d'une organisation. Garde seulement `Accounts[].State`, `Accounts[].Status` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-ACCESS-016` Aucune clé d'API Amazon Bedrock à long terme n'est active

Pourquoi : Une clé d'API Bedrock à long terme est une simple ligne de texte. Quiconque la détient peut appeler les modèles sur votre facture, jusqu'à son expiration ou sa révocation. Elle se retrouve collée dans des notebooks, des fichiers de configuration et des messages, et une clé volée sert à faire tourner des modèles à vos frais. AWS la juge plus risquée qu'une clé à court terme.

Ce point s'appuie sur les guides de sécurité d'AWS.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws iam list-service-specific-credentials --all-users --service-name bedrock.amazonaws.com --max-items 1000` | `iam:ListServiceSpecificCredentials` | une fois | Garde seulement `ServiceSpecificCredentials[].UserName`, `ServiceSpecificCredentials[].Status`, `ServiceSpecificCredentials[].ExpirationDate`, `IsTruncated` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-ACCESS-024` Aucune fonction Lambda n'a de variable d'environnement nommée comme un secret

Pourquoi : Un mot de passe ou une clé d'API placés dans les variables d'environnement d'une fonction sont lisibles par toute personne autorisée à consulter la configuration de la fonction, et ils se retrouvent dans les fichiers de déploiement et les captures d'écran.

Ce que ce point lit : L'État des lieux lit le nom des variables et jamais leur valeur, qu'il retire avant d'écrire quoi que ce soit. Un nom comme DB_PASSWORD ou API_KEY laisse penser que la valeur est un secret. Un nom qui indique où le secret est rangé, comme DB_SECRET_ARN, n'est pas compté. Un secret rangé sous un nom anodin n'est pas vu.

Ce point s'appuie sur les guides de sécurité d'AWS.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws lambda list-functions` | `lambda:ListFunctions` | par région active | Garde seulement `Functions[].FunctionName`, `Functions[].Runtime`, `Functions[].PackageType`, `Functions[].Environment.Variables{}` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-EXPOSE-008` Le partage public des instantanés EBS et des AMI est bloqué dans chaque région active

Pourquoi : Un instantané EBS ou une AMI partagé avec tout le monde peut être copié depuis n'importe quel compte AWS, avec les données qu'il contient. AWS propose, région par région, un blocage de l'accès public qui refuse ce partage.

Ce que ce point lit : Pour les instantanés, le script attend le mode qui bloque tout partage public : il masque aussi les instantanés rendus publics avant son activation. Pour les AMI, AWS propose un seul mode, qui bloque les nouveaux partages publics. Le script ne lit que ce réglage : savoir si une copie est publique aujourd'hui relève d'une autre vérification de cette liste.

Ce point s'appuie sur les guides de sécurité d'AWS.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws ec2 get-snapshot-block-public-access-state` | `ec2:GetSnapshotBlockPublicAccessState` | par région active | Garde seulement `State` : le reste de la réponse est retiré avant d'être écrit. |
| `aws ec2 get-image-block-public-access-state` | `ec2:GetImageBlockPublicAccessState` | par région active | Garde seulement `ImageBlockPublicAccessState` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-EXPOSE-009` Les groupes de sécurité par défaut ne laissent passer aucun trafic

Pourquoi : Chaque VPC a un groupe de sécurité par défaut, et AWS y place ce que vous lancez sans choisir de groupe. AWS le crée avec deux règles : le trafic entre les membres du groupe, et tout le trafic sortant. Une machine placée là par erreur peut donc joindre toutes les autres du groupe et envoyer des données n'importe où.

Ce que ce point lit : Le script liste chaque groupe par défaut qui garde au moins une règle, celles d'AWS comprises : un nouveau VPC apparaît donc ici tant qu'elles n'ont pas été retirées.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws ec2 describe-security-groups --filters Name=group-name,Values=default` | `ec2:DescribeSecurityGroups` | par région active | Garde seulement `SecurityGroups[].GroupId`, `SecurityGroups[].GroupName`, `SecurityGroups[].IpPermissions[].IpProtocol`, `SecurityGroups[].IpPermissionsEgress[].IpProtocol` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-EXPOSE-010` Aucun domaine OpenSearch, aucun cluster Redshift ni aucun cluster EKS n'est réglé pour être joignable depuis Internet

Pourquoi : Un moteur de recherche, un entrepôt de données ou le point d'entrée de gestion d'un cluster Kubernetes joignable depuis Internet est à la portée de n'importe qui, depuis n'importe où. Il ne reste alors qu'une politique d'accès, un mot de passe ou une clé entre vos données et Internet, et une seule erreur suffit.

Ce que ce point lit : Le script lit le réglage qu'AWS garde pour chacun : un domaine OpenSearch hors d'un VPC, un cluster Redshift marqué accessible publiquement, un cluster EKS dont le point de terminaison public est activé, même limité à quelques adresses. Il ne lit pas la politique d'accès d'un domaine : un domaine listé peut donc encore refuser les inconnus.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST, du CERT-FR et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws opensearch list-domain-names` | `es:ListDomainNames` | par région active | Garde seulement `DomainNames[].DomainName` : le reste de la réponse est retiré avant d'être écrit. |
| `aws opensearch describe-domain --domain-name {item.DomainName}` | `es:DescribeDomain` | par domaine de recherche | Garde seulement `DomainStatus.DomainName`, `DomainStatus.EngineVersion`, `DomainStatus.VPCOptions.VPCId` : le reste de la réponse est retiré avant d'être écrit. |
| `aws redshift describe-clusters` | `redshift:DescribeClusters` | par région active | Garde seulement `Clusters[].ClusterIdentifier`, `Clusters[].PubliclyAccessible` : le reste de la réponse est retiré avant d'être écrit. |
| `aws eks list-clusters` | `eks:ListClusters` | par région active |  |
| `aws eks describe-cluster --name {item}` | `eks:DescribeCluster` | par cluster | Garde seulement `cluster.name`, `cluster.version`, `cluster.resourcesVpcConfig.endpointPublicAccess` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-EXPOSE-011` Chaque instance EC2 en cours d'exécution est gérée par Systems Manager

Pourquoi : Session Manager, dans Systems Manager, ouvre une session sur une machine sans port SSH ou RDP ouvert et sans clé à garder, et il enregistre qui s'est connecté. Il ne fonctionne que sur une machine gérée par Systems Manager : son agent tourne, son rôle l'y autorise et elle peut joindre AWS.

Ce que ce point lit : Le script compare les instances en cours d'exécution avec celles que Systems Manager voit en ligne. Dans une région où Systems Manager n'en voit aucune, toutes les instances sont listées : l'agent, le rôle ou l'accès à AWS y fait défaut. Savoir si SSH ou RDP est ouvert à tout Internet relève d'une autre vérification de cette liste.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws ec2 describe-instances` | `ec2:DescribeInstances` | par région active | Garde seulement `Reservations[].Instances[].InstanceId`, `Reservations[].Instances[].State.Name`, `Reservations[].Instances[].MetadataOptions.HttpEndpoint`, `Reservations[].Instances[].MetadataOptions.HttpTokens`, `Reservations[].Instances[].PublicIpAddress?` : le reste de la réponse est retiré avant d'être écrit. |
| `aws ssm describe-instance-information` | `ssm:DescribeInstanceInformation` | par région active | Garde seulement `InstanceInformationList[].InstanceId`, `InstanceInformationList[].PingStatus` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-EXPOSE-012` Les Application Load Balancers ouverts sur Internet et les distributions CloudFront font passer chaque visiteur en HTTPS

Pourquoi : Une page servie en HTTP circule en clair : quelqu'un sur le même réseau peut la lire ou la modifier en chemin, formulaires de connexion et cookies de session compris.

Ce que ce point lit : Le script lit chaque Application Load Balancer ouvert sur Internet : chaque écouteur HTTP doit répondre par une redirection vers HTTPS ou par une réponse fixe, dans son action par défaut comme dans ses règles. Il lit chaque distribution CloudFront : aucun comportement ne doit laisser entrer un visiteur en HTTP sans le rediriger. Les Network Load Balancers et les Classic Load Balancers ne sont pas lus.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws elbv2 describe-load-balancers` | `elasticloadbalancing:DescribeLoadBalancers` | par région active | Garde seulement `LoadBalancers[].LoadBalancerArn`, `LoadBalancers[].LoadBalancerName`, `LoadBalancers[].Scheme`, `LoadBalancers[].Type` : le reste de la réponse est retiré avant d'être écrit. |
| `aws elbv2 describe-listeners --load-balancer-arn {item.LoadBalancerArn}` | `elasticloadbalancing:DescribeListeners` | par équilibreur de charge | Garde seulement `Listeners[].ListenerArn`, `Listeners[].Protocol`, `Listeners[].Port` : le reste de la réponse est retiré avant d'être écrit. |
| `aws elbv2 describe-rules --listener-arn {item.ListenerArn}` | `elasticloadbalancing:DescribeRules` | par écouteur | Garde seulement `Rules[].IsDefault`, `Rules[].Actions[].Type`, `Rules[].Actions[].RedirectConfig.Protocol` : le reste de la réponse est retiré avant d'être écrit. |
| `aws cloudfront list-distributions` | `cloudfront:ListDistributions` | une fois | Garde seulement `DistributionList.Items[].Id`, `DistributionList.Items[].DefaultCacheBehavior.ViewerProtocolPolicy`, `DistributionList.Items[].CacheBehaviors.Items[].ViewerProtocolPolicy`, `DistributionList.Items[].WebACLId`, `DistributionList.IsTruncated`, `DistributionList.NextMarker` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-EXPOSE-013` Chaque base de données RDS et chaque cluster Aurora est chiffré au repos

Pourquoi : Une base non chiffrée laisse ses données lisibles sur ses disques, dans ses sauvegardes automatiques, ses instantanés et ses réplicas. Le chiffrement au repos se choisit à la création de la base et ne s'active pas ensuite.

Ce que ce point lit : Le script lit ce réglage pour chaque base et chaque cluster, jamais la clé utilisée. Il lit le réglage d'un cluster plutôt que celui de ses instances, et celui de la base source plutôt que celui d'un réplica en lecture.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws rds describe-db-instances` | `rds:DescribeDBInstances` | par région active |  |
| `aws rds describe-db-clusters` | `rds:DescribeDBClusters` | par région active |  |

### `SL-EXPOSE-014` Aucune fonction Lambda n'est ouverte à tout le monde

Pourquoi : Une fonction dont la politique basée sur les ressources autorise tout le monde peut être appelée depuis n'importe quel compte AWS, ou depuis Internet par une URL de fonction sans authentification. Un inconnu peut alors faire tourner votre code, avec vos données et à vos frais.

Ce que ce point lit : Le script ne lit que la politique de chaque fonction, jamais son code ni ses réglages. Une instruction qui autorise tout le monde est considérée comme ouverte, sauf si une condition la limite à un compte, une organisation, une ressource ou un réseau précis. Il en va de même pour une instruction qui laisse Amazon S3 appeler la fonction sans condition de ce type.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws lambda list-functions` | `lambda:ListFunctions` | par région active | Garde seulement `Functions[].FunctionName`, `Functions[].Runtime`, `Functions[].PackageType`, `Functions[].Environment.Variables{}` : le reste de la réponse est retiré avant d'être écrit. |
| `aws lambda get-policy --function-name {item.FunctionName}` | `lambda:GetPolicy` | par fonction | Garde seulement `Policy` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-NOTICE-007` Les fichiers journaux de CloudTrail sont validés et la politique de leur bucket ne les rend pas publics

Pourquoi : Quelqu'un qui s'introduit dans un compte cherche souvent à effacer ses traces. Avec la validation des fichiers journaux, CloudTrail écrit chaque heure un fichier de synthèse signé, qui permet de prouver plus tard qu'aucun fichier journal n'a été modifié ni supprimé. Ces fichiers décrivent aussi tout ce qui se passe dans le compte : ils ne doivent pas être lisibles par n'importe qui.

Ce que ce point lit : Pour chaque journal de suivi qui couvre toutes les régions, le script vérifie que la validation est activée et que la politique du bucket qui reçoit les fichiers ne rend pas ce bucket public. Les listes de contrôle d'accès du bucket restent hors de sa portée. Quand le bucket appartient à un autre compte, souvent le compte d'archivage des journaux de l'organisation, le script ne peut en général pas lire sa politique depuis ce compte-ci. La ligne l'indique alors, et cette politique se vérifie depuis ce compte-là.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et de l'ENISA.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws s3api list-buckets` | `s3:ListAllMyBuckets` | une fois | Garde seulement `Buckets[].Name` : le reste de la réponse est retiré avant d'être écrit. |
| `aws cloudtrail describe-trails` | `cloudtrail:DescribeTrails` | une fois |  |
| `aws s3api get-bucket-policy-status --bucket {item.S3BucketName}` | `s3:GetBucketPolicyStatus` | par journal de suivi | Garde seulement `PolicyStatus.IsPublic` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-NOTICE-008` AWS Config enregistre les changements dans chaque région active

Pourquoi : AWS Config garde l'historique des réglages de vos ressources : qui a ouvert un groupe de sécurité, quand un bucket est devenu public. Après un incident, c'est lui qui dit ce qui a changé, et quand. Il fonctionne région par région, avec un enregistreur qu'il faut démarrer.

Ce que ce point lit : Dans chaque région, le script vérifie que cet enregistreur existe et qu'il est en marche. Les types de ressources enregistrés ne font pas partie de cette vérification.

Ce point s'appuie sur les guides de sécurité d'AWS, du NIST et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws configservice describe-configuration-recorder-status` | `config:DescribeConfigurationRecorderStatus` | par région active | Garde seulement `ConfigurationRecordersStatus[].recording`, `ConfigurationRecordersStatus[].lastStatus` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-NOTICE-009` Security Hub CSPM, qui compare vos réglages aux bonnes pratiques d'AWS, est activé dans chaque région active

Pourquoi : Security Hub CSPM compare les réglages de votre compte aux bonnes pratiques d'AWS et rassemble au même endroit les résultats de GuardDuty, d'Inspector et d'autres services. Il fonctionne région par région : dans une région où il est désactivé, aucun réglage n'est comparé.

Ce que ce point lit : Le script vérifie qu'il est activé, sans regarder quelles normes sont activées.

Ce point s'appuie sur les guides de sécurité d'AWS.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws securityhub describe-hub` | `securityhub:DescribeHub` | par région active | Garde seulement `SubscribedAt` : le reste de la réponse est retiré avant d'être écrit. |

### `SL-NOTICE-010` Une règle EventBridge transmet les connexions de l'utilisateur root à une cible

Pourquoi : L'utilisateur root peut tout faire dans le compte. Vous devez être prévenu tout de suite d'une connexion que vous n'attendiez pas.

Ce que ce point lit : Tant qu'un journal de suivi enregistre, CloudTrail transmet chaque connexion à la console à EventBridge, dans la région où elle a eu lieu. Pour l'utilisateur root, AWS l'enregistre dans l'une de ces régions : us-east-1, us-east-2, us-west-2. Dans chacune, le script cherche une règle activée du bus d'événements par défaut qui reçoit ces connexions et possède une cible. Il vérifie aussi qu'un journal de suivi couvrant toutes les régions est en marche. Il ne sait pas si quelqu'un lit les alertes reçues, et ne tient pas compte d'une alarme construite sur un filtre de métrique des journaux CloudTrail.

Ce point s'appuie sur les guides de sécurité d'AWS et du CERT-FR.

| Commande | Action IAM | Portée | Remarque |
| --- | --- | --- | --- |
| `aws cloudtrail describe-trails` | `cloudtrail:DescribeTrails` | une fois |  |
| `aws cloudtrail get-trail-status --name {item.TrailARN}` | `cloudtrail:GetTrailStatus` | par journal de suivi, dans sa région d'origine |  |
| `aws events list-rules` | `events:ListRules` | par région active |  |
| `aws events list-targets-by-rule --rule {item.Name}` | `events:ListTargetsByRule` | par règle | Seulement pour les éléments dont `EventPattern` nomme `AWS Console Sign In via CloudTrail` comme `detail-type`. Garde seulement `Targets[].Arn` : le reste de la réponse est retiré avant d'être écrit. |

## Ce que le script ne lit jamais

Un test du script échoue dès qu'un appel touche l'une de ces actions.

- Le contenu de vos fichiers S3 : le script lit les réglages des buckets, jamais ce qu'ils contiennent. Actions : `s3:GetObject*`, `s3:SelectObjectContent`.
- La valeur de vos secrets, et ce que protègent vos clés de chiffrement : rien n'est déchiffré. Actions : `kms:Decrypt`, `kms:GenerateDataKey*`, `secretsmanager:BatchGetSecretValue`, `secretsmanager:GetSecretValue`, `ssm:GetParameter*`.
- La valeur de vos paramètres Systems Manager. Actions : `ssm:GetParameter`, `ssm:GetParameters`, `ssm:GetParametersByPath`.
- Le contenu de vos journaux : CloudWatch Logs, les journaux de vos bases de données et l'historique des événements CloudTrail. Actions : `cloudtrail:LookupEvents`, `logs:FilterLogEvents`, `logs:GetLogEvents`, `logs:GetQueryResults`, `logs:StartQuery`, `rds:DownloadDBLogFilePortion`.
- Les montants de votre facture et de vos coûts. Actions : `aws-portal:*`, `billing:*`, `budgets:DescribeBudget*`, `budgets:ViewBudget`, `ce:*`, `cur:*`, `freetier:*`.
  Sauf ces lectures, nommées une par une :
  - `aws budgets describe-budget-notifications-for-account` (`budgets:ViewBudget`) : Elle dit quel budget a une alerte et si cette alerte porte sur les dépenses réelles. Le seuil de chaque alerte est retiré avant que la réponse soit écrite.
  - `aws budgets describe-budgets` (`budgets:ViewBudget`) : Elle dit le type de chaque budget, ce qu'il mesure, la vue de facturation sur laquelle il porte et s'il est limité par un filtre ou réparti par personne. Seuls le nom du budget, son type, le nom de sa mesure, l'identifiant de sa vue de facturation, le nom de ses filtres, le genre d'identité dont il compte les dépenses (utilisateurs IAM Identity Center ou identités IAM) et le fait que sa limite s'applique à chacune sont gardés. Les utilisateurs et les rôles qu'un budget couvre ne sont pas gardés. La limite, les dépenses et les valeurs des filtres sont retirées avant que la réponse soit écrite.
  - `aws ce get-anomaly-monitors` (`ce:GetAnomalyMonitors`) : Elle dit si un moniteur d'anomalies de coûts existe. Seul l'identifiant de chaque moniteur est gardé.
  - `aws ce get-anomaly-subscriptions` (`ce:GetAnomalySubscriptions`) : Elle dit si un moniteur a un abonnement aux alertes avec un destinataire. Le seuil, le nom et les adresses des destinataires sont retirés avant que la réponse soit écrite.
- Les variables d'environnement de vos fonctions Lambda, qui contiennent souvent des secrets. Actions : `lambda:GetFunction`, `lambda:GetFunctionConfiguration`, `lambda:ListFunctions`.
  Sauf ces lectures, nommées une par une :
  - `aws lambda list-functions` (`lambda:ListFunctions`) : Elle donne la liste de vos fonctions et le nom de leurs variables d'environnement, ce qui suffit pour repérer un secret rangé au mauvais endroit. La réponse d'AWS contient aussi les valeurs. Le script les retire en mémoire et garde seulement les noms, avant d'écrire quoi que ce soit.
- Les scripts de démarrage de vos instances EC2, qui contiennent souvent des secrets. Actions : `ec2:DescribeInstanceAttribute`, `ec2:DescribeLaunchTemplateVersions`, `ec2:GetConsoleOutput`, `ec2:GetLaunchTemplateData`.
- Les éléments de vos tables DynamoDB et les messages de vos files SQS et de vos rubriques SNS. Actions : `dynamodb:BatchGetItem`, `dynamodb:GetItem`, `dynamodb:Query`, `dynamodb:Scan`, `sns:Publish`, `sqs:ReceiveMessage`.
- Le texte de vos modèles CloudFormation, qui peut contenir des valeurs en clair. Actions : `cloudformation:GetTemplate`.

## Où vont ces réponses

Le script n'envoie rien à personne : il ne parle qu'à AWS, et ses fichiers restent chez vous. Il n'installe rien et ne se met pas à jour tout seul. Si Claude Code vous montre le rapport, son texte passe par votre session Claude.

Il y a une exception. Si l'AWS CLI est absente, trop ancienne ou non connectée, un assistant qui dispose d'un serveur MCP AWS peut faire ces mêmes appels à la place du script. Les réponses complètes d'AWS passent alors par l'assistant, donc par le fournisseur de son modèle, y compris ce que le script retire habituellement : les valeurs des variables d'environnement de vos fonctions Lambda, les montants de vos budgets, les adresses de vos contacts. L'assistant les enregistre sur votre machine pour le script, qui supprime ces fichiers dès que son relevé est écrit. L'assistant doit vous prévenir et attendre votre accord avant de commencer.
