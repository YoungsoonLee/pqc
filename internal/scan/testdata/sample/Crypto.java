class Crypto {
  void f() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    Signature s = Signature.getInstance("SHA256withECDSA");
  }
}
