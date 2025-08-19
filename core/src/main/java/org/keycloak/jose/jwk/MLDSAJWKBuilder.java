package org.keycloak.jose.jwk;

import java.security.Key;
import java.util.Base64;

import org.keycloak.crypto.KeyUse;

public class MLDSAJWKBuilder {


    public MLDSAJWKBuilder() {
        System.out.println("[MLDSAJWKBuilder] Initialized");
    }
    
    public JWK mldsa(Key key, String kid, String alg, KeyUse use) {
        System.out.printf("[MLDSAJWKBuilder] Building JWK for kid=%s, alg=%s%n", kid, alg);
        
        JWK jwk = new JWK();
        jwk.setKeyId(kid);
        jwk.setKeyType("PQC");          
        jwk.setAlgorithm(alg);
        jwk.setPublicKeyUse(use == null ? null : use.toString().toLowerCase());

        String encodedKey = Base64.getUrlEncoder().withoutPadding().encodeToString(key.getEncoded());
        jwk.setOtherClaims("x", encodedKey);

        return jwk;
    }
}
