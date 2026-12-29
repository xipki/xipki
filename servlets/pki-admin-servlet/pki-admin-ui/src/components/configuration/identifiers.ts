// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

// Catalogued from XiPKI ff34862ccf and crypto-core 7.0.0-20261101.152642-2.
// OIDs/aliases are protocol identifiers; the CA remains authoritative for availability.
export interface Identifier {
  name: string
  oid: string
  aliases: string[]
}
export const identifiers: Record<string, Identifier[]> = {
  ExtensionID: [
    { name: 'noRevAvail', oid: '2.5.29.56', aliases: ['NOREVAVAIL', '2.5.29.56'] },
    {
      name: 'subjectDirectoryAttributes',
      oid: '2.5.29.9',
      aliases: ['SUBJECTDIRECTORYATTRIBUTES', '2.5.29.9'],
    },
    {
      name: 'SubjectKeyIdentifier',
      oid: '2.5.29.14',
      aliases: ['SUBJECTKEYIDENTIFIER', '2.5.29.14'],
    },
    { name: 'KeyUsage', oid: '2.5.29.15', aliases: ['KEYUSAGE', '2.5.29.15'] },
    {
      name: 'SubjectAlternativeName',
      oid: '2.5.29.17',
      aliases: ['SUBJECTALTERNATIVENAME', 'SUBJECTALTNAME', '2.5.29.17'],
    },
    { name: 'BasicConstraints', oid: '2.5.29.19', aliases: ['BASICCONSTRAINTS', '2.5.29.19'] },
    {
      name: 'BiometricInfo',
      oid: '1.3.6.1.5.5.7.1.2',
      aliases: ['BIOMETRICINFO', '1.3.6.1.5.5.7.1.2'],
    },
    {
      name: 'CRLDistributionPoints',
      oid: '2.5.29.31',
      aliases: ['CRLDISTRIBUTIONPOINTS', 'CRLDPS', '2.5.29.31'],
    },
    {
      name: 'CertificatePolicies',
      oid: '2.5.29.32',
      aliases: ['CERTIFICATEPOLICIES', '2.5.29.32'],
    },
    {
      name: 'AuthorityKeyIdentifier',
      oid: '2.5.29.35',
      aliases: ['AUTHORITYKEYIDENTIFIER', '2.5.29.35'],
    },
    {
      name: 'ExtendedKeyUsage',
      oid: '2.5.29.37',
      aliases: ['EXTENDEDKEYUSAGE', 'EXTKEYUSAGE', '2.5.29.37'],
    },
    {
      name: 'AuthorityInfoAccess',
      oid: '1.3.6.1.5.5.7.1.1',
      aliases: ['AUTHORITYINFOACCESS', '1.3.6.1.5.5.7.1.1'],
    },
    {
      name: 'SignedCertificateTimestampList',
      oid: '1.3.6.1.4.1.11129.2.4.2',
      aliases: ['SIGNEDCERTIFICATETIMESTAMPLIST', 'SCTL', '1.3.6.1.4.1.11129.2.4.2'],
    },
    {
      name: 'IssuerAlternativeName',
      oid: '2.5.29.18',
      aliases: ['ISSUERALTERNATIVENAME', 'ISSUERALTNAME', '2.5.29.18'],
    },
    { name: 'NameConstraints', oid: '2.5.29.30', aliases: ['NAMECONSTRAINTS', '2.5.29.30'] },
    { name: 'PolicyMappings', oid: '2.5.29.33', aliases: ['POLICYMAPPINGS', '2.5.29.33'] },
    { name: 'PolicyConstrains', oid: '2.5.29.36', aliases: ['POLICYCONSTRAINS', '2.5.29.36'] },
    {
      name: 'PrivateKeyUsagePeriod',
      oid: '2.5.29.16',
      aliases: ['PRIVATEKEYUSAGEPERIOD', '2.5.29.16'],
    },
    { name: 'FreshestCRL', oid: '2.5.29.46', aliases: ['FRESHESTCRL', '2.5.29.46'] },
    { name: 'InhibitAnyPolicy', oid: '2.5.29.54', aliases: ['INHIBITANYPOLICY', '2.5.29.54'] },
    {
      name: 'SubjectInfoAccess',
      oid: '1.3.6.1.5.5.7.1.11',
      aliases: ['SUBJECTINFOACCESS', '1.3.6.1.5.5.7.1.11'],
    },
    {
      name: 'PreCertificate',
      oid: '1.3.6.1.4.1.11129.2.4.3',
      aliases: ['PRECERTIFICATE', '1.3.6.1.4.1.11129.2.4.3'],
    },
    {
      name: 'OCSPNoCheck',
      oid: '1.3.6.1.5.5.7.48.1.5',
      aliases: ['OCSPNOCHECK', '1.3.6.1.5.5.7.48.1.5'],
    },
    {
      name: 'SMIMECapabilities',
      oid: '1.2.840.113549.1.9.15',
      aliases: ['SMIMECAPABILITIES', '1.2.840.113549.1.9.15'],
    },
    {
      name: 'QCStatements',
      oid: '1.3.6.1.5.5.7.1.3',
      aliases: ['QCSTATEMENTS', '1.3.6.1.5.5.7.1.3'],
    },
    {
      name: 'TLSFeature',
      oid: '1.3.6.1.5.5.7.1.24',
      aliases: ['TLSFEATURE', '1.3.6.1.5.5.7.1.24'],
    },
    {
      name: 'CCC-K-VehicleCert',
      oid: '1.3.6.1.4.1.41577.5.1',
      aliases: ['CCCKVEHICLECERT', '1.3.6.1.4.1.41577.5.1'],
    },
    {
      name: 'CCC-F-ExternalCACert',
      oid: '1.3.6.1.4.1.41577.5.2',
      aliases: ['CCCFEXTERNALCACERT', '1.3.6.1.4.1.41577.5.2'],
    },
    {
      name: 'CCC-E-InstanceCACert',
      oid: '1.3.6.1.4.1.41577.5.3',
      aliases: ['CCCEINSTANCECACERT', '1.3.6.1.4.1.41577.5.3'],
    },
    {
      name: 'CCC-H-EndpointCert',
      oid: '1.3.6.1.4.1.41577.5.4',
      aliases: ['CCCHENDPOINTCERT', '1.3.6.1.4.1.41577.5.4'],
    },
    {
      name: 'CCC-P-VehicleOEMEncCert',
      oid: '1.3.6.1.4.1.41577.5.5',
      aliases: ['CCCPVEHICLEOEMENCCERT', '1.3.6.1.4.1.41577.5.5'],
    },
    {
      name: 'CCC-Q-VehicleOEMSigCert',
      oid: '1.3.6.1.4.1.41577.5.6',
      aliases: ['CCCQVEHICLEOEMSIGCERT', '1.3.6.1.4.1.41577.5.6'],
    },
    {
      name: 'CCC-DeviceEncCert',
      oid: '1.3.6.1.4.1.41577.5.7',
      aliases: ['CCCDEVICEENCCERT', '1.3.6.1.4.1.41577.5.7'],
    },
    {
      name: 'CCC-VehicleIntermediateCert',
      oid: '1.3.6.1.4.1.41577.5.8',
      aliases: ['CCCVEHICLEINTERMEDIATECERT', '1.3.6.1.4.1.41577.5.8'],
    },
    {
      name: 'CCC-J-VehicleOEMCACert',
      oid: '1.3.6.1.4.1.41577.5.9',
      aliases: ['CCCJVEHICLEOEMCACERT', '1.3.6.1.4.1.41577.5.9'],
    },
    {
      name: 'CCC-M-VehicleOEMCACert',
      oid: '1.3.6.1.4.1.41577.5.10',
      aliases: ['CCCMVEHICLEOEMCACERT', '1.3.6.1.4.1.41577.5.10'],
    },
    {
      name: 'CCC-R-CertificationBodyCert',
      oid: '1.3.6.1.4.1.41577.5.14',
      aliases: ['CCCRCERTIFICATIONBODYCERT', '1.3.6.1.4.1.41577.5.14'],
    },
    {
      name: 'CCC-S-SBxDKisIntermediateCACert',
      oid: '1.3.6.1.4.1.41577.5.15',
      aliases: ['CCCSSBXDKISINTERMEDIATECACERT', '1.3.6.1.4.1.41577.5.15'],
    },
    {
      name: 'CCC-T-SBxDKisEndpointCert',
      oid: '1.3.6.1.4.1.41577.5.16',
      aliases: ['CCCTSBXDKISENDPOINTCERT', '1.3.6.1.4.1.41577.5.16'],
    },
    {
      name: 'CCC-U-SBxDKisRootCACert',
      oid: '1.3.6.1.4.1.41577.5.17',
      aliases: ['CCCUSBXDKISROOTCACERT', '1.3.6.1.4.1.41577.5.17'],
    },
    {
      name: 'Microsoft-CertificateTemplateName',
      oid: '1.3.6.1.4.1.311.20.2',
      aliases: ['MICROSOFTCERTIFICATETEMPLATENAME', '1.3.6.1.4.1.311.20.2'],
    },
    {
      name: 'Microsoft-CertificateTemplateInformation',
      oid: '1.3.6.1.4.1.311.21.7',
      aliases: ['MICROSOFTCERTIFICATETEMPLATEINFORMATION', '1.3.6.1.4.1.311.21.7'],
    },
    {
      name: 'Microsoft-SID',
      oid: '1.3.6.1.4.1.311.25.2',
      aliases: ['MICROSOFTSID', '1.3.6.1.4.1.311.25.2'],
    },
    {
      name: 'CN-ResidentIdCardNumber',
      oid: '1.2.156.10260.4.1.1.1',
      aliases: ['CNRESIDENTIDCARDNUMBER', '1.2.156.10260.4.1.1.1'],
    },
    {
      name: 'CN-PassportNumber',
      oid: '1.2.156.10260.4.1.1.2',
      aliases: ['CNPASSPORTNUMBER', '1.2.156.10260.4.1.1.2'],
    },
    {
      name: 'CN-SocialInsuranceNumber',
      oid: '1.2.156.10260.4.1.2',
      aliases: ['CNSOCIALINSURANCENUMBER', '1.2.156.10260.4.1.2'],
    },
    {
      name: 'CN-UnifiedSocialCreditCode',
      oid: '1.2.156.10260.4.4.4',
      aliases: ['CNUNIFIEDSOCIALCREDITCODE', '1.2.156.10260.4.4.4'],
    },
    {
      name: 'SPDM-Extension',
      oid: '1.3.6.1.4.1.412.274.6',
      aliases: ['SPDMEXTENSION', '1.3.6.1.4.1.412.274.6'],
    },
    {
      name: 'STIR-JWTClaimConstraints',
      oid: '1.3.6.1.5.5.7.1.27',
      aliases: ['STIRJWTCLAIMCONSTRAINTS', '1.3.6.1.5.5.7.1.27'],
    },
    {
      name: 'STIR-TNAuthList',
      oid: '1.3.6.1.5.5.7.1.26',
      aliases: ['STIRTNAUTHLIST', '1.3.6.1.5.5.7.1.26'],
    },
    {
      name: 'IPAddrBlocks',
      oid: '1.3.6.1.5.5.7.1.7',
      aliases: ['IPADDRBLOCKS', '1.3.6.1.5.5.7.1.7'],
    },
    {
      name: 'IPAddrBlocksV2',
      oid: '1.3.6.1.5.5.7.1.28',
      aliases: ['IPADDRBLOCKSV2', '1.3.6.1.5.5.7.1.28'],
    },
    {
      name: 'ASIdentifiers',
      oid: '1.3.6.1.5.5.7.1.8',
      aliases: ['ASIDENTIFIERS', '1.3.6.1.5.5.7.1.8'],
    },
    {
      name: 'ASIdentifiersV2',
      oid: '1.3.6.1.5.5.7.1.29',
      aliases: ['ASIDENTIFIERSV2', '1.3.6.1.5.5.7.1.29'],
    },
    { name: 'MASA-URL', oid: '1.3.6.1.5.5.7.1.32', aliases: ['MASAURL', '1.3.6.1.5.5.7.1.32'] },
    {
      name: 'MRTD-NameChange',
      oid: '2.23.136.1.1.6.1',
      aliases: ['MRTDNAMECHANGE', '2.23.136.1.1.6.1'],
    },
    {
      name: 'MRTD-DocumentTypeList',
      oid: '2.23.136.1.1.6.2',
      aliases: ['MRTDDOCUMENTTYPELIST', '2.23.136.1.1.6.2'],
    },
    { name: 'dice-ueid', oid: '2.23.133.5.4.4', aliases: ['DICEUEID', '2.23.133.5.4.4'] },
  ],
  AttributeType: [
    {
      name: 'emailAddress',
      oid: '1.2.840.113549.1.9.1',
      aliases: ['EMAILADDRESS', 'E', 'EMAIL', '1.2.840.113549.1.9.1'],
    },
    { name: 'commonName', oid: '2.5.4.3', aliases: ['COMMONNAME', 'CN', '2.5.4.3'] },
    { name: 'surname', oid: '2.5.4.4', aliases: ['SURNAME', '2.5.4.4'] },
    { name: 'serialNumber', oid: '2.5.4.5', aliases: ['SERIALNUMBER', 'SN', '2.5.4.5'] },
    { name: 'country', oid: '2.5.4.6', aliases: ['COUNTRY', 'C', '2.5.4.6'] },
    { name: 'locality', oid: '2.5.4.7', aliases: ['LOCALITY', 'L', '2.5.4.7'] },
    { name: '2.5.4.8', oid: '2.5.4.8', aliases: ['2.5.4.8'] },
    { name: 'state', oid: '2.5.4.9', aliases: ['STATE', 'S', '2.5.4.9'] },
    { name: 'organization', oid: '2.5.4.10', aliases: ['ORGANIZATION', 'O', '2.5.4.10'] },
    {
      name: 'organizationalUnit',
      oid: '2.5.4.11',
      aliases: ['ORGANIZATIONALUNIT', 'ORGANIZATIONUNIT', 'OU', '2.5.4.11'],
    },
    { name: 'title', oid: '2.5.4.12', aliases: ['TITLE', 'T', '2.5.4.12'] },
    { name: 'businessCategory', oid: '2.5.4.15', aliases: ['BUSINESSCATEGORY', '2.5.4.15'] },
    { name: 'givenName', oid: '2.5.4.42', aliases: ['GIVENNAME', 'GN', '2.5.4.42'] },
    { name: 'initials', oid: '2.5.4.43', aliases: ['INITIALS', 'I', '2.5.4.43'] },
    { name: 'generationQualifier', oid: '2.5.4.44', aliases: ['GENERATIONQUALIFIER', '2.5.4.44'] },
    { name: 'dnQualifier', oid: '2.5.4.46', aliases: ['DNQUALIFIER', 'DNQ', '2.5.4.46'] },
    { name: 'pseudonym', oid: '2.5.4.65', aliases: ['PSEUDONYM', '2.5.4.65'] },
    {
      name: 'organizationIdentifier',
      oid: '2.5.4.97',
      aliases: ['ORGANIZATIONIDENTIFIER', 'OI', '2.5.4.97'],
    },
    {
      name: 'jurIncorporationLocality',
      oid: '1.3.6.1.4.1.311.60.2.1.1',
      aliases: [
        'JURINCORPORATIONLOCALITY',
        'JURISDICTIONLOCALITYNAME',
        'JIL',
        '1.3.6.1.4.1.311.60.2.1.1',
      ],
    },
    {
      name: 'jurIncorporationState',
      oid: '1.3.6.1.4.1.311.60.2.1.2',
      aliases: [
        'JURINCORPORATIONSTATE',
        'JURISDICTIONSTATEORPROVINCENAME',
        'JIS',
        '1.3.6.1.4.1.311.60.2.1.2',
      ],
    },
    {
      name: 'jurIncorporationCountry',
      oid: '1.3.6.1.4.1.311.60.2.1.3',
      aliases: [
        'JURINCORPORATIONCOUNTRY',
        'JURISDICTIONCOUNTRYNAME',
        'JIC',
        '1.3.6.1.4.1.311.60.2.1.3',
      ],
    },
    {
      name: 'domainComponent',
      oid: '0.9.2342.19200300.100.1.25',
      aliases: ['DOMAINCOMPONENT', 'DC', '0.9.2342.19200300.100.1.25'],
    },
    { name: 'name', oid: '2.5.4.41', aliases: ['NAME', '2.5.4.41'] },
    {
      name: 'telephoneNumber',
      oid: '2.5.4.20',
      aliases: ['TELEPHONENUMBER', 'TELEPHONE', '2.5.4.20'],
    },
    { name: 'dmdname', oid: '2.5.4.54', aliases: ['DMDNAME', '2.5.4.54'] },
    {
      name: 'userid',
      oid: '0.9.2342.19200300.100.1.1',
      aliases: ['USERID', 'UID', '0.9.2342.19200300.100.1.1'],
    },
    {
      name: 'unstructuredName',
      oid: '1.2.840.113549.1.9.2',
      aliases: ['UNSTRUCTUREDNAME', '1.2.840.113549.1.9.2'],
    },
    {
      name: 'unstructuredAddress',
      oid: '1.2.840.113549.1.9.8',
      aliases: ['UNSTRUCTUREDADDRESS', '1.2.840.113549.1.9.8'],
    },
    {
      name: 'matter-node-id',
      oid: '1.3.6.1.4.1.37244.1.1',
      aliases: ['MATTERNODEID', '1.3.6.1.4.1.37244.1.1'],
    },
    {
      name: 'matter-firmware-signing-id',
      oid: '1.3.6.1.4.1.37244.1.2',
      aliases: ['MATTERFIRMWARESIGNINGID', '1.3.6.1.4.1.37244.1.2'],
    },
    {
      name: 'matter-icac-id',
      oid: '1.3.6.1.4.1.37244.1.3',
      aliases: ['MATTERICACID', '1.3.6.1.4.1.37244.1.3'],
    },
    {
      name: 'matter-rcac-id',
      oid: '1.3.6.1.4.1.37244.1.4',
      aliases: ['MATTERRCACID', '1.3.6.1.4.1.37244.1.4'],
    },
    {
      name: 'matter-fabric-id',
      oid: '1.3.6.1.4.1.37244.1.5',
      aliases: ['MATTERFABRICID', '1.3.6.1.4.1.37244.1.5'],
    },
    {
      name: 'matter-noc_cat',
      oid: '1.3.6.1.4.1.37244.1.6',
      aliases: ['MATTERNOCCAT', '1.3.6.1.4.1.37244.1.6'],
    },
    {
      name: 'matter-vvs-id',
      oid: '1.3.6.1.4.1.37244.1.7',
      aliases: ['MATTERVVSID', '1.3.6.1.4.1.37244.1.7'],
    },
    {
      name: 'matter-oid-vid',
      oid: '1.3.6.1.4.1.37244.2.1',
      aliases: ['MATTEROIDVID', '1.3.6.1.4.1.37244.2.1'],
    },
    {
      name: 'matter-oid-pid',
      oid: '1.3.6.1.4.1.37244.2.2',
      aliases: ['MATTEROIDPID', '1.3.6.1.4.1.37244.2.2'],
    },
  ],
  ExtendedKeyUsageID: [
    { name: 'any', oid: '2.5.29.37.0', aliases: ['ANY', '2.5.29.37.0'] },
    { name: 'serverAuth', oid: '1.3.6.1.5.5.7.3.1', aliases: ['SERVERAUTH', '1.3.6.1.5.5.7.3.1'] },
    { name: 'clientAuth', oid: '1.3.6.1.5.5.7.3.2', aliases: ['CLIENTAUTH', '1.3.6.1.5.5.7.3.2'] },
    {
      name: 'codeSigning',
      oid: '1.3.6.1.5.5.7.3.3',
      aliases: ['CODESIGNING', '1.3.6.1.5.5.7.3.3'],
    },
    {
      name: 'emailProtection',
      oid: '1.3.6.1.5.5.7.3.4',
      aliases: ['EMAILPROTECTION', '1.3.6.1.5.5.7.3.4'],
    },
    {
      name: 'timestamping',
      oid: '1.3.6.1.5.5.7.3.8',
      aliases: ['TIMESTAMPING', '1.3.6.1.5.5.7.3.8'],
    },
    {
      name: 'OCSPSigning',
      oid: '1.3.6.1.5.5.7.3.9',
      aliases: ['OCSPSIGNING', '1.3.6.1.5.5.7.3.9'],
    },
    {
      name: 'pkinitKPClientAuth',
      oid: '1.3.6.1.5.2.3.4',
      aliases: ['PKINITKPCLIENTAUTH', '1.3.6.1.5.2.3.4'],
    },
    { name: 'pkinitKPKDC', oid: '1.3.6.1.5.2.3.5', aliases: ['PKINITKPKDC', '1.3.6.1.5.2.3.5'] },
    { name: 'sshClient', oid: '1.3.6.1.5.5.7.3.21', aliases: ['SSHCLIENT', '1.3.6.1.5.5.7.3.21'] },
    { name: 'sshServer', oid: '1.3.6.1.5.5.7.3.22', aliases: ['SSHSERVER', '1.3.6.1.5.5.7.3.22'] },
    {
      name: 'bundleSecurity',
      oid: '1.3.6.1.5.5.7.3.35',
      aliases: ['BUNDLESECURITY', '1.3.6.1.5.5.7.3.35'],
    },
    { name: 'cmcCA', oid: '1.3.6.1.5.5.7.3.27', aliases: ['CMCCA', '1.3.6.1.5.5.7.3.27'] },
    { name: 'cmcRA', oid: '1.3.6.1.5.5.7.3.28', aliases: ['CMCRA', '1.3.6.1.5.5.7.3.28'] },
    {
      name: 'cmcArchive',
      oid: '1.3.6.1.5.5.7.3.29',
      aliases: ['CMCARCHIVE', '1.3.6.1.5.5.7.3.29'],
    },
    { name: 'cmKGA', oid: '1.3.6.1.5.5.7.3.32', aliases: ['CMKGA', '1.3.6.1.5.5.7.3.32'] },
    {
      name: 'certTransparency',
      oid: '1.3.6.1.4.1.11129.2.4.4',
      aliases: ['CERTTRANSPARENCY', '1.3.6.1.4.1.11129.2.4.4'],
    },
    {
      name: 'DMTF-eku-responder-auth',
      oid: '1.3.6.1.4.1.412.274.3',
      aliases: ['DMTFEKURESPONDERAUTH', '1.3.6.1.4.1.412.274.3'],
    },
    {
      name: 'DMTF-eku-requestor-auth',
      oid: '1.3.6.1.4.1.412.274.4',
      aliases: ['DMTFEKUREQUESTORAUTH', '1.3.6.1.4.1.412.274.4'],
    },
    {
      name: 'tcg-dice-kp-identityInit',
      oid: '2.23.133.5.4.100.6',
      aliases: ['TCGDICEKPIDENTITYINIT', '2.23.133.5.4.100.6'],
    },
    {
      name: 'tcg-dice-kp-identityLoc',
      oid: '2.23.133.5.4.100.7',
      aliases: ['TCGDICEKPIDENTITYLOC', '2.23.133.5.4.100.7'],
    },
    {
      name: 'tcg-dice-kp-attestInit',
      oid: '2.23.133.5.4.100.8',
      aliases: ['TCGDICEKPATTESTINIT', '2.23.133.5.4.100.8'],
    },
    {
      name: 'tcg-dice-kp-attestLoc',
      oid: '2.23.133.5.4.100.9',
      aliases: ['TCGDICEKPATTESTLOC', '2.23.133.5.4.100.9'],
    },
    {
      name: 'tcg-dice-kp-assertInit',
      oid: '2.23.133.5.4.100.10',
      aliases: ['TCGDICEKPASSERTINIT', '2.23.133.5.4.100.10'],
    },
    {
      name: 'tcg-dice-kp-assertLoc',
      oid: '2.23.133.5.4.100.11',
      aliases: ['TCGDICEKPASSERTLOC', '2.23.133.5.4.100.11'],
    },
    {
      name: 'tcg-dice-kp-eca',
      oid: '2.23.133.5.4.100.12',
      aliases: ['TCGDICEKPECA', '2.23.133.5.4.100.12'],
    },
    {
      name: 'tcg-kp-PlatformAttributeCertificate',
      oid: '2.23.133.8.2',
      aliases: ['TCGKPPLATFORMATTRIBUTECERTIFICATE', '2.23.133.8.2'],
    },
    {
      name: 'tcg-kp-PlatformKeyCertificate',
      oid: '2.23.133.8.4',
      aliases: ['TCGKPPLATFORMKEYCERTIFICATE', '2.23.133.8.4'],
    },
    {
      name: 'tcg-kp-DeltaPlatformAttributeCertificate',
      oid: '2.23.133.8.5',
      aliases: ['TCGKPDELTAPLATFORMATTRIBUTECERTIFICATE', '2.23.133.8.5'],
    },
    {
      name: 'tcg-kp-DeltaPlatformKeyCertificate',
      oid: '2.23.133.8.6',
      aliases: ['TCGKPDELTAPLATFORMKEYCERTIFICATE', '2.23.133.8.6'],
    },
    {
      name: 'tcg-kp-AdditionalPlatformAttributeCertificate',
      oid: '2.23.133.8.7',
      aliases: ['TCGKPADDITIONALPLATFORMATTRIBUTECERTIFICATE', '2.23.133.8.7'],
    },
    {
      name: 'tcg-kp-AdditionalPlatformKeyCertificate',
      oid: '2.23.133.8.8',
      aliases: ['TCGKPADDITIONALPLATFORMKEYCERTIFICATE', '2.23.133.8.8'],
    },
  ],
  AccessMethodID: [
    {
      name: 'OCSP',
      oid: '1.3.6.1.5.5.7.48.1',
      aliases: ['OCSP', 'PKIXOCSP', '1.3.6.1.5.5.7.48.1'],
    },
    { name: 'CAIssuers', oid: '1.3.6.1.5.5.7.48.2', aliases: ['CAISSUERS', '1.3.6.1.5.5.7.48.2'] },
    {
      name: 'timeStamping',
      oid: '1.3.6.1.5.5.7.48.3',
      aliases: ['TIMESTAMPING', '1.3.6.1.5.5.7.48.3'],
    },
    {
      name: 'CARepository',
      oid: '1.3.6.1.5.5.7.48.5',
      aliases: ['CAREPOSITORY', '1.3.6.1.5.5.7.48.5'],
    },
  ],
  CertificatePolicyID: [
    { name: 'any', oid: '2.5.29.32.0', aliases: ['ANY', '2.5.29.32.0'] },
    {
      name: 'DomainValidation',
      oid: '2.23.140.1.2.1',
      aliases: ['DOMAINVALIDATION', '2.23.140.1.2.1'],
    },
    {
      name: 'OrganizationValidation',
      oid: '2.23.140.1.2.2',
      aliases: ['ORGANIZATIONVALIDATION', '2.23.140.1.2.2'],
    },
    {
      name: 'IndividualValidation',
      oid: '2.23.140.1.2.3',
      aliases: ['INDIVIDUALVALIDATION', '2.23.140.1.2.3'],
    },
    {
      name: 'ExtendedValidation',
      oid: '2.23.140.1.1',
      aliases: ['EXTENDEDVALIDATION', '2.23.140.1.1'],
    },
    {
      name: 'ETSI-qcp-natural',
      oid: '0.4.0.194112.1.0',
      aliases: ['ETSIQCPNATURAL', '0.4.0.194112.1.0'],
    },
    {
      name: 'ETSI-qcp-legal',
      oid: '0.4.0.194112.1.1',
      aliases: ['ETSIQCPLEGAL', '0.4.0.194112.1.1'],
    },
    {
      name: 'ETSI-qcp-natural-qscd',
      oid: '0.4.0.194112.1.2',
      aliases: ['ETSIQCPNATURALQSCD', '0.4.0.194112.1.2'],
    },
    {
      name: 'ETSI-qcp-legal-qscd',
      oid: '0.4.0.194112.1.3',
      aliases: ['ETSIQCPLEGALQSCD', '0.4.0.194112.1.3'],
    },
    { name: 'ETSI-qcp-web', oid: '0.4.0.194112.1.4', aliases: ['ETSIQCPWEB', '0.4.0.194112.1.4'] },
    {
      name: 'ETSI-qcp-web-psd2',
      oid: '0.4.0.19495.3.1',
      aliases: ['ETSIQCPWEBPSD2', '0.4.0.19495.3.1'],
    },
  ],
  SubjectDirectoryAttributeType: [
    { name: 'title', oid: '2.5.4.12', aliases: ['TITLE', '2.5.4.12'] },
    {
      name: 'dateOfBirth',
      oid: '1.3.6.1.5.5.7.9.1',
      aliases: ['DATEOFBIRTH', '1.3.6.1.5.5.7.9.1'],
    },
    {
      name: 'placeOfBirth',
      oid: '1.3.6.1.5.5.7.9.2',
      aliases: ['PLACEOFBIRTH', '1.3.6.1.5.5.7.9.2'],
    },
    { name: 'gender', oid: '1.3.6.1.5.5.7.9.3', aliases: ['GENDER', '1.3.6.1.5.5.7.9.3'] },
    {
      name: 'countryOfCitizenship',
      oid: '1.3.6.1.5.5.7.9.4',
      aliases: ['COUNTRYOFCITIZENSHIP', '1.3.6.1.5.5.7.9.4'],
    },
    {
      name: 'countryOfResidence',
      oid: '1.3.6.1.5.5.7.9.5',
      aliases: ['COUNTRYOFRESIDENCE', '1.3.6.1.5.5.7.9.5'],
    },
    {
      name: 'TCG-PlatformSpecification',
      oid: '2.23.133.2.17',
      aliases: ['TCGPLATFORMSPECIFICATION', '2.23.133.2.17'],
    },
    {
      name: 'TCG-CredentialSpecification',
      oid: '2.23.133.2.23',
      aliases: ['TCGCREDENTIALSPECIFICATION', '2.23.133.2.23'],
    },
    {
      name: 'TCG-CredentialType',
      oid: '2.23.133.2.25',
      aliases: ['TCGCREDENTIALTYPE', '2.23.133.2.25'],
    },
    {
      name: 'TCG-PlatformConfiguration-v3',
      oid: '2.23.133.5.1.7.3',
      aliases: ['TCGPLATFORMCONFIGURATIONV3', '2.23.133.5.1.7.3'],
    },
    {
      name: 'TCG-PlatformConfigUri-v3',
      oid: '2.23.133.5.1.7.4',
      aliases: ['TCGPLATFORMCONFIGURIV3', '2.23.133.5.1.7.4'],
    },
    {
      name: 'TCG-PreviousPlatformCertificates',
      oid: '2.23.133.2.26',
      aliases: ['TCGPREVIOUSPLATFORMCERTIFICATES', '2.23.133.2.26'],
    },
    {
      name: 'TCG-TbbSecurityAssertions-v3',
      oid: '2.23.133.2.27',
      aliases: ['TCGTBBSECURITYASSERTIONSV3', '2.23.133.2.27'],
    },
    {
      name: 'TCG-CryptographicAnchors',
      oid: '2.23.133.2.28',
      aliases: ['TCGCRYPTOGRAPHICANCHORS', '2.23.133.2.28'],
    },
    {
      name: 'TCG-PlatformOwnership',
      oid: '2.23.133.2.29',
      aliases: ['TCGPLATFORMOWNERSHIP', '2.23.133.2.29'],
    },
    {
      name: 'TCG-ManufacturingAssertions',
      oid: '2.23.133.2.30',
      aliases: ['TCGMANUFACTURINGASSERTIONS', '2.23.133.2.30'],
    },
  ],
  QCStatementID: [
    {
      name: 'QCStatement1',
      oid: '1.3.6.1.5.5.7.11.1',
      aliases: ['QCSTATEMENT1', 'QCSTATEMENTV1', '1.3.6.1.5.5.7.11.1'],
    },
    {
      name: 'QCStatement2',
      oid: '1.3.6.1.5.5.7.11.2',
      aliases: ['QCSTATEMENT2', 'QCSTATEMENTV2', '1.3.6.1.5.5.7.11.2'],
    },
    {
      name: 'QcCompliance',
      oid: '0.4.0.1862.1.1',
      aliases: ['QCCOMPLIANCE', 'ETSIQCSQCCOMPLIANCE', '0.4.0.1862.1.1'],
    },
    {
      name: 'QcLimitValue',
      oid: '0.4.0.1862.1.2',
      aliases: ['QCLIMITVALUE', 'ETSIQCSQCLIMITVALUE', '0.4.0.1862.1.2'],
    },
    {
      name: 'QcRetentionPeriod',
      oid: '0.4.0.1862.1.3',
      aliases: ['QCRETENTIONPERIOD', 'ETSIQCSQCRETENTIONPERIOD', '0.4.0.1862.1.3'],
    },
    {
      name: 'QcSSCD',
      oid: '0.4.0.1862.1.4',
      aliases: ['QCSSCD', 'ETSIQCSQCSSCD', '0.4.0.1862.1.4'],
    },
    { name: 'QcPDS', oid: '0.4.0.1862.1.5', aliases: ['QCPDS', 'ETSIQCSQCPDS', '0.4.0.1862.1.5'] },
    {
      name: 'QcType',
      oid: '0.4.0.1862.1.6',
      aliases: ['QCTYPE', 'ETSIQCSQCTYPE', '0.4.0.1862.1.6'],
    },
    {
      name: 'QcCClegislation',
      oid: '0.4.0.1862.1.7',
      aliases: ['QCCCLEGISLATION', 'ETSIQCSQCCCLEGISLATION', '0.4.0.1862.1.7'],
    },
    {
      name: 'psd2-qcStatement',
      oid: '0.4.0.19495.2',
      aliases: ['PSD2QCSTATEMENT', 'ETSIPSD2QCSTATEMENT', '0.4.0.19495.2'],
    },
  ],
  OtherNameID: [
    {
      name: 'DMTF-device-info',
      oid: '1.3.6.1.4.1.412.274.1',
      aliases: ['DMTFDEVICEINFO', '1.3.6.1.4.1.412.274.1'],
    },
    {
      name: 'TCG-platformIdentifier',
      oid: '2.23.133.5.1.8',
      aliases: ['TCGPLATFORMIDENTIFIER', '2.23.133.5.1.8'],
    },
    {
      name: 'HardwareModuleName',
      oid: '1.3.6.1.5.5.7.8.4',
      aliases: ['HARDWAREMODULENAME', '1.3.6.1.5.5.7.8.4'],
    },
    {
      name: 'SmtpUTF8Mailbox',
      oid: '1.3.6.1.5.5.7.8.9',
      aliases: ['SMTPUTF8MAILBOX', '1.3.6.1.5.5.7.8.9'],
    },
    {
      name: 'MACAddress',
      oid: '1.3.6.1.5.5.7.8.12',
      aliases: ['MACADDRESS', '1.3.6.1.5.5.7.8.12'],
    },
  ],
}

export const keySpecs = [
  'RSA2048',
  'RSA3072',
  'RSA4096',
  'P256',
  'P384',
  'P521',
  'BRAINPOOLP256R1',
  'BRAINPOOLP384R1',
  'BRAINPOOLP512R1',
  'SM2',
  'X25519',
  'X448',
  'ED25519',
  'ED448',
  'MLDSA44',
  'MLDSA65',
  'MLDSA87',
  'MLKEM512',
  'MLKEM768',
  'MLKEM1024',
  'MLDSA44-RSA2048',
  'MLDSA44-ED25519',
  'MLDSA44-P256',
  'MLDSA65-RSA3072',
  'MLDSA65-RSA4096',
  'MLDSA65-P256',
  'MLDSA65-P384',
  'MLDSA65-BP256',
  'MLDSA65-ED25519',
  'MLDSA87-P384',
  'MLDSA87-BP384',
  'MLDSA87-ED448',
  'MLDSA87-RSA3072',
  'MLDSA87-RSA4096',
  'MLDSA87-P521',
  'MLKEM768-RSA2048',
  'MLKEM768-RSA3072',
  'MLKEM768-RSA4096',
  'MLKEM768-X25519',
  'MLKEM768-P256',
  'MLKEM768-P384',
  'MLKEM768-BP256',
  'MLKEM1024-RSA3072',
  'MLKEM1024-P384',
  'MLKEM1024-BP384',
  'MLKEM1024-X448',
  'MLKEM1024-P521',
]
export const signAlgorithms = [
  'SHA1WITHRSA',
  'SHA224WITHRSA',
  'SHA256WITHRSA',
  'SHA384WITHRSA',
  'SHA512WITHRSA',
  'SHA3-224WITHRSA',
  'SHA3-256WITHRSA',
  'SHA3-384WITHRSA',
  'SHA3-512WITHRSA',
  'SHA1WITHRSAANDMGF1',
  'SHA224WITHRSAANDMGF1',
  'SHA256WITHRSAANDMGF1',
  'SHA384WITHRSAANDMGF1',
  'SHA512WITHRSAANDMGF1',
  'SHA3-224WITHRSAANDMGF1',
  'SHA3-256WITHRSAANDMGF1',
  'SHA3-384WITHRSAANDMGF1',
  'SHA3-512WITHRSAANDMGF1',
  'SHAKE128WITHRSAPSS',
  'SHAKE256WITHRSAPSS',
  'SHA1WITHECDSA',
  'SHA224WITHECDSA',
  'SHA256WITHECDSA',
  'SHA384WITHECDSA',
  'SHA512WITHECDSA',
  'SHA3-224WITHECDSA',
  'SHA3-256WITHECDSA',
  'SHA3-384WITHECDSA',
  'SHA3-512WITHECDSA',
  'SM3WITHSM2',
  'SHAKE128WITHECDSA',
  'SHAKE256WITHECDSA',
  'ED25519',
  'ED448',
  'HMACSHA1',
  'HMACSHA224',
  'HMACSHA256',
  'HMACSHA384',
  'HMACSHA512',
  'HMACSHA3-224',
  'HMACSHA3-256',
  'HMACSHA3-384',
  'HMACSHA3-512',
  'AES-GMAC',
  'AES-GMAC',
  'AES-GMAC',
  'DHPOP-X25519',
  'DHPOP-X448',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
  'KEM-HMAC-SHA256',
  'MLDSA44-RSA2048-PSS-SHA256',
  'MLDSA44-Ed25519-SHA512',
  'MLDSA44-ECDSA-P256-SHA256',
  'MLDSA65-RSA3072-PSS-SHA512',
  'MLDSA65-RSA4096-PSS-SHA512',
  'MLDSA65-ECDSA-P256-SHA512',
  'MLDSA65-ECDSA-P384-SHA512',
  'MLDSA65-ECDSA-brainpoolP256r1-SHA512',
  'MLDSA65-Ed25519-SHA512',
  'MLDSA87-ECDSA-P384-SHA512',
  'MLDSA87-ECDSA-brainpoolP384r1-SHA512',
  'MLDSA87-Ed448-SHAKE256',
  'MLDSA87-RSA3072-PSS-SHA512',
  'MLDSA87-RSA4096-PSS-SHA512',
  'MLDSA87-ECDSA-P521-SHA512',
]

export const identifierNames = (group: string): string[] => identifiers[group].map((v) => v.name)
export const normalizeIdentifier = (value: string): string =>
  value.toUpperCase().replace(/[_ -]/g, '')
export function identifierOid(value: string, group: string): string {
  const name = normalizeIdentifier(value)
  return identifiers[group].find((v) => v.oid === value || v.aliases.includes(name))?.oid || value
}
export function identifierLabel(value: string): string {
  const name = normalizeIdentifier(value)
  const match = Object.values(identifiers)
    .flat()
    .find((v) => v.oid === value || v.aliases.includes(name))
  return match ? `${match.name} (${match.oid})` : value
}
