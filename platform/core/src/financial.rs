//! Проверка формата реквизитов без запросов к банкам и блокчейнам.
use sha3::{Digest, Keccak256};

pub(crate) fn normalize(kind: &str, value: &str) -> Result<String, String> {
    match kind {
        "card" => card(value),
        "iban" => iban(value),
        "bitcoin" => bitcoin(value),
        "ethereum" => ethereum(value),
        "tron" => tron(value),
        _ => Err("Неизвестный тип реквизита".into()),
    }
}

fn card(raw: &str) -> Result<String, String> {
    let digits: String = raw.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    let invalid = || "Номер карты: 13–19 цифр, пробелы или дефисы; требуется верная контрольная сумма Луна".to_string();
    if !(13..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) || digits.starts_with('0')
        || digits.bytes().all(|b| b == digits.as_bytes()[0]) { return Err(invalid()); }
    let sum: u32 = digits.bytes().rev().enumerate().map(|(i,b)| {
        let n = u32::from(b-b'0') * if i%2 == 1 {2} else {1};
        if n > 9 {n-9} else {n}
    }).sum();
    if sum%10 != 0 {return Err(invalid());}
    Ok(digits)
}

fn iban(raw: &str) -> Result<String, String> {
    let value: String = raw.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
    let invalid = || "IBAN Казахстана: KZ, 20 символов, код банка из 3 цифр и верная контрольная сумма MOD-97".to_string();
    if value.len() != 20 || !value.starts_with("KZ") || !value.bytes().all(|b| b.is_ascii_alphanumeric())
        || !value.as_bytes()[2..7].iter().all(|b| b.is_ascii_digit()) {return Err(invalid());}
    let check: u8 = value[2..4].parse().map_err(|_| invalid())?;
    if !(2..=98).contains(&check) {return Err(invalid());}
    let mut remainder = 0u32;
    for byte in value[4..].bytes().chain(value[..4].bytes()) {
        remainder = if byte.is_ascii_digit() {(remainder*10 + u32::from(byte-b'0'))%97}
            else {(remainder*100 + u32::from(byte-b'A'+10))%97};
    }
    if remainder != 1 {return Err(invalid());}
    Ok(value)
}

fn bitcoin(value: &str) -> Result<String, String> {
    let invalid = || "Нужен адрес Bitcoin mainnet с верной суммой Base58Check, Bech32 или Bech32m".to_string();
    if value.to_ascii_lowercase().starts_with("bc1") {
        let (hrp, _, _) = bech32::segwit::decode(value).map_err(|_| invalid())?;
        if !hrp.to_string().eq_ignore_ascii_case("bc") {return Err(invalid());}
        return Ok(value.to_ascii_lowercase());
    }
    if !(26..=35).contains(&value.len()) {return Err(invalid());}
    let bytes = bs58::decode(value).with_check(None).into_vec().map_err(|_| invalid())?;
    if bytes.len() != 21 || ![0,5].contains(&bytes[0]) {return Err(invalid());}
    Ok(value.to_string())
}

fn ethereum(value: &str) -> Result<String, String> {
    let invalid = || "Нужен адрес Ethereum: 0x и 40 шестнадцатеричных знаков; смешанный регистр проверяется по EIP-55".to_string();
    if !value.is_ascii() || value.len() != 42 || !value[..2].eq_ignore_ascii_case("0x") {return Err(invalid());}
    let hex = &value[2..];
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {return Err(invalid());}
    let lower = hex.to_ascii_lowercase();
    if hex.bytes().any(|b| b.is_ascii_lowercase()) && hex.bytes().any(|b| b.is_ascii_uppercase()) {
        let hash = Keccak256::digest(lower.as_bytes());
        for (i, byte) in hex.bytes().enumerate() {
            if byte.is_ascii_alphabetic() {
                let nibble = if i%2 == 0 {hash[i/2] >> 4} else {hash[i/2] & 15};
                if byte.is_ascii_uppercase() != (nibble >= 8) {return Err(invalid());}
            }
        }
    }
    Ok(format!("0x{lower}"))
}

fn tron(value: &str) -> Result<String, String> {
    let invalid = || "Нужен адрес TRON: 34 знака, начало T и верная сумма Base58Check".to_string();
    if value.len() != 34 || !value.starts_with('T') {return Err(invalid());}
    let bytes = bs58::decode(value).with_check(Some(0x41)).into_vec().map_err(|_| invalid())?;
    if bytes.len() != 21 {return Err(invalid());}
    Ok(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cards_iban_and_masked_values_are_strict() {
        assert_eq!(card("4111 1111-1111 1111").unwrap(),"4111111111111111");
        assert_eq!(card("378282246310005").unwrap(),"378282246310005");
        assert!(card("4222222222222").is_ok());
        assert!(card("4000000000000000006").is_ok());
        for value in ["0000000000000000","4111111111111112","4111 **** 1111","4111x111111111111"] {assert!(card(value).is_err());}
        assert_eq!(iban("kz86 125k zt50 0410 0100").unwrap(),"KZ86125KZT5004100100");
        for value in ["KZ00125KZT5004100100","KZ86125KZT5004100101","DE89370400440532013000","КZ86125KZT5004100100"] {assert!(iban(value).is_err());}
    }
    #[test]
    fn bitcoin_checksums_versions_and_case() {
        for value in ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa","3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"] {assert!(bitcoin(value).is_ok(),"{value}");}
        for value in ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb","bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
            "bc1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4","tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"] {assert!(bitcoin(value).is_err(),"{value}");}
    }
    #[test]
    fn ethereum_eip55_and_tron_base58_are_not_blindly_lowercased() {
        let address="0x5Aeda56215b167893e80B4fE645BA6d5Bab767DE";
        // Проверенный пример EIP-55; неверный смешанный регистр отклоняется.
        assert_eq!(ethereum("0x5AEDA56215b167893e80B4fE645BA6d5Bab767DE").unwrap(), address.to_ascii_lowercase());
        assert!(ethereum("0x5aEDA56215b167893e80B4fE645BA6d5Bab767DE").is_err());
        assert!(ethereum("0x0011").is_err());
        assert!(ethereum(&"я".repeat(21)).is_err());
        assert!(ethereum(&"€".repeat(14)).is_err());
        let tron_address="TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL";
        assert_eq!(tron(tron_address).unwrap(),tron_address);
        assert!(tron(&tron_address.to_ascii_lowercase()).is_err());
        assert!(tron("TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeM").is_err());
    }
}
