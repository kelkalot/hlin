# What anti-artex needs from Zeek: the default logs as JSON, with the JA4
# package adding the TLS client fingerprint to ssl.log.
@load packages
redef LogAscii::use_json = T;

# JA4 itself is BSD-licensed. The package's other methods are under the FoxIO
# License 1.1, which excludes hosted and managed services. anti-artex reads
# none of them, so they are off and a deployment never comes to depend on one.
redef FINGERPRINT::JA4S_enabled = F;
redef FINGERPRINT::JA4H_enabled = F;
redef FINGERPRINT::JA4L_enabled = F;
redef FINGERPRINT::JA4SSH_enabled = F;
redef FINGERPRINT::JA4T_enabled = F;
redef FINGERPRINT::JA4TS_enabled = F;
redef FINGERPRINT::JA4D_enabled = F;
redef FINGERPRINT::JA4N_enabled = F;
redef FINGERPRINT::JA4X_enabled = F;
