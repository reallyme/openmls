use std::{
    collections::HashMap,
    env,
    fs::File,
    io::{BufReader, BufWriter},
    path::PathBuf,
};

use base64::Engine;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
struct SerializableKeyStore {
    values: HashMap<String, String>,
}

pub fn get_file_path(file_name: &String) -> PathBuf {
    let tmp_folder = env::temp_dir();
    tmp_folder.join(file_name)
}

impl super::MemoryStorage {
    fn get_file_path(user_name: &str) -> PathBuf {
        get_file_path(&("openmls_cli_".to_owned() + user_name + "_ks.json"))
    }

    pub fn save_to_file(&self, output_file: &File) -> Result<(), String> {
        let writer = BufWriter::new(output_file);

        let mut ser_ks = SerializableKeyStore::default();
        for (key, value) in &*self.values.read().unwrap() {
            ser_ks.values.insert(
                base64::prelude::BASE64_STANDARD.encode(key),
                base64::prelude::BASE64_STANDARD.encode(value),
            );
        }

        match serde_json::to_writer_pretty(writer, &ser_ks) {
            Ok(()) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn save(&self, user_name: String) -> Result<(), String> {
        let ks_output_path = Self::get_file_path(&user_name);

        match File::create(ks_output_path) {
            Ok(output_file) => self.save_to_file(&output_file),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn load_from_file(&mut self, input_file: &File) -> Result<(), String> {
        // Prepare file reader.
        let reader = BufReader::new(input_file);

        // Read the JSON contents of the file as an instance of `SerializableKeyStore`.
        match serde_json::from_reader::<BufReader<&File>, SerializableKeyStore>(reader) {
            Ok(ser_ks) => {
                // Decode the entire fixture before changing the stored rows.
                let rows =
                    decode_rows(ser_ks).map_err(|_| "Invalid base64 in key store".to_owned())?;
                let mut ks_map = self.values.write().unwrap();
                ks_map.extend(rows);
                Ok(())
            }
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn load(&mut self, user_name: String) -> Result<(), String> {
        let ks_input_path = Self::get_file_path(&user_name);

        match File::open(ks_input_path) {
            Ok(input_file) => self.load_from_file(&input_file),
            Err(e) => Err(e.to_string()),
        }
    }
}

type Rows = HashMap<Vec<u8>, Vec<u8>>;

fn decode_rows(store: SerializableKeyStore) -> Result<Rows, base64::DecodeError> {
    let engine = base64::prelude::BASE64_STANDARD;
    store
        .values
        .into_iter()
        .map(|(key, value)| Ok((engine.decode(key)?, engine.decode(value)?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{decode_rows, SerializableKeyStore};

    #[test]
    fn malformed_base64_is_rejected() {
        let mut store = SerializableKeyStore::default();
        store.values.insert("a2V5".to_owned(), "!".to_owned());
        assert!(decode_rows(store).is_err());
    }
}
