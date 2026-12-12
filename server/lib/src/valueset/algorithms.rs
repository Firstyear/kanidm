use crate::{
    prelude::*,
    schema::SchemaAttribute,
    valueset::{DbValueSetV2, ScimResolveStatus, ValueSet, ValueSetResolveStatus, ValueSetScimPut},
};
use kanidm_proto::scim_v1::ScimAsymmetricAlg;
use num_enum::{IntoPrimitive, TryFromPrimitive};
use std::fmt;

#[derive(Debug, Clone, Copy, IntoPrimitive, TryFromPrimitive, PartialEq, Eq)]
#[repr(i32)]
pub enum AsymmetricAlg {
    ES384 = -35,
    ES256 = -7,
    RS256 = -257,
}

impl fmt::Display for AsymmetricAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ES384 => write!(f, "ES384"),
            Self::ES256 => write!(f, "ES256"),
            Self::RS256 => write!(f, "RS256"),
        }
    }
}

impl From<ScimAsymmetricAlg> for AsymmetricAlg {
    fn from(s_alg: ScimAsymmetricAlg) -> Self {
        match s_alg {
            ScimAsymmetricAlg::ES384 => Self::ES384,
            ScimAsymmetricAlg::ES256 => Self::ES256,
            ScimAsymmetricAlg::RS256 => Self::RS256,
        }
    }
}

impl From<AsymmetricAlg> for ScimAsymmetricAlg {
    fn from(s_alg: AsymmetricAlg) -> Self {
        match s_alg {
            AsymmetricAlg::ES384 => Self::ES384,
            AsymmetricAlg::ES256 => Self::ES256,
            AsymmetricAlg::RS256 => Self::RS256,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ValueSetAsymmetricAlg {
    alg: AsymmetricAlg
}

impl ValueSetAsymmetricAlg {
    pub fn new(alg: AsymmetricAlg) -> Box<Self> {
        Box::new(Self { alg })
    }

    pub fn from_dbvs2(data: i32) -> Result<ValueSet, OperationError> {
        let alg = AsymmetricAlg::try_from(data)
            .map_err(|_| OperationError::InvalidValueState)?;
        Ok(Box::new(Self { alg }))
    }

}

impl ValueSetScimPut for ValueSetAsymmetricAlg {
    fn from_scim_json_put(value: JsonValue) -> Result<ValueSetResolveStatus, OperationError> {
        let alg: ScimAsymmetricAlg = serde_json::from_value(value)
            .map_err(|err| {
                error!(?err, "SCIM Asymmetric Algorithm syntax invalid");
                OperationError::SC0035AsymmetricAlgSyntaxInvalid
            })?;

        let alg = AsymmetricAlg::from(alg);

        Ok(ValueSetResolveStatus::Resolved(Box::new(Self {
            alg,
        })))
    }
}

impl ValueSetT for ValueSetAsymmetricAlg {
    fn insert_checked(&mut self, _value: Value) -> Result<bool, OperationError> {
        debug_assert!(false);
        Err(OperationError::InvalidValueState)
    }

    fn clear(&mut self) {}

    fn remove(&mut self, pv: &PartialValue, _cid: &Cid) -> bool {
        self.contains(pv)
    }

    fn contains(&self, pv: &PartialValue) -> bool {
        match pv {
            PartialValue::Iutf8(s) => {
                match self.alg {
                    AsymmetricAlg::ES384 => s == "ES384",
                    AsymmetricAlg::ES256 => s == "ES256",
                    AsymmetricAlg::RS256 => s == "RS256",
                }
            }
            _ => false,
        }
    }

    fn len(&self) -> usize { 1 }

    fn syntax(&self) -> SyntaxType {
        SyntaxType::AsymmetricAlg
    }

    fn validate(&self, _schema_attr: &SchemaAttribute) -> bool {
        true
    }

    fn to_proto_string_clone_iter(&self) -> Box<dyn Iterator<Item = String> + '_> {
        Box::new(std::iter::once(self.alg.to_string()))
    }

    fn to_scim_value(&self) -> Option<ScimResolveStatus> {
        Some(
        ScimResolveStatus::Resolved(
            ScimAsymmetricAlg::from(self.alg).into()
        )
        )
    }

    fn to_db_valueset_v2(&self) -> DbValueSetV2 {
        DbValueSetV2::AsymmetricAlg(self.alg.into())
    }

    fn to_partialvalue_iter(&self) -> Box<dyn Iterator<Item = PartialValue> + '_> {
        Box::new(std::iter::empty())
    }

    fn to_value_iter(&self) -> Box<dyn Iterator<Item = Value> + '_> {
        Box::new(std::iter::empty())
    }

    fn equal(&self, other: &ValueSet) -> bool {
        other.to_asymmetric_alg_single()
            .map(|alg| alg == self.alg)
            .unwrap_or_default()
    }

    fn merge(&mut self, _other: &ValueSet) -> Result<(), OperationError> {
        debug_assert!(false);
        Err(OperationError::InvalidValueState)
    }

    fn to_asymmetric_alg_single(&self) -> Option<AsymmetricAlg> {
        Some(self.alg)
    }
}

