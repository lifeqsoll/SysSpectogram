//! Host-window preprocessing compatible with `sysspectogram.preprocess.scaler`.
//!
//! This module only transforms already ordered, finite feature windows. It does
//! not select columns or promote the output into production inference.

use serde_json::Value;

const MAX_FEATURES: usize = 4096;
const MAX_WINDOW_VALUES: usize = 1_048_576;

/// Refuse to score a window unless the model's stored feature order matches.
pub fn validate_feature_order(actual: &[String], expected: &[String]) -> Result<(), String> {
    if actual.is_empty() || expected.is_empty() || actual.len() != expected.len() {
        return Err("feature order length is invalid".into());
    }
    if actual.iter().any(|name| name.trim().is_empty())
        || actual
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != actual.len()
        || expected
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != expected.len()
    {
        return Err("feature order contains empty or duplicate names".into());
    }
    if actual != expected {
        return Err("feature order does not match model metadata".into());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum ScalerKind {
    Robust,
    MinMax,
}

#[derive(Debug, Clone)]
pub struct WindowScaler {
    kind: ScalerKind,
    n_features: usize,
    center: Vec<f64>,
    scale: Vec<f64>,
    min: Vec<f64>,
    with_centering: bool,
    with_scaling: bool,
}

impl WindowScaler {
    /// Read the existing pickle-free scaler.json formats without fitting.
    pub fn from_json(raw: &str) -> Result<Self, String> {
        let value: Value = serde_json::from_str(raw).map_err(|e| format!("scaler JSON: {e}"))?;
        if value.get("format").and_then(Value::as_str) != Some("sysspectogram.scaler.json") {
            return Err("unsupported scaler format".into());
        }
        if value.get("version").and_then(Value::as_u64) != Some(1) {
            return Err("unsupported scaler version".into());
        }
        let n_features = value
            .get("n_features")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| (1..=MAX_FEATURES).contains(n))
            .ok_or_else(|| "invalid scaler feature count".to_string())?;
        let kind = match value
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("robust")
        {
            "robust" => ScalerKind::Robust,
            "minmax" => ScalerKind::MinMax,
            _ => return Err("unsupported scaler kind".into()),
        };
        let with_centering = value
            .get("with_centering")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let with_scaling = value
            .get("with_scaling")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let center = if matches!(kind, ScalerKind::Robust) && with_centering {
            number_array(&value, "center", n_features)?
        } else {
            vec![0.0; n_features]
        };
        let scale = if matches!(kind, ScalerKind::MinMax) || with_scaling {
            number_array(&value, "scale", n_features)?
        } else {
            vec![1.0; n_features]
        };
        let min = if matches!(kind, ScalerKind::MinMax) {
            number_array(&value, "min", n_features)?
        } else {
            vec![0.0; n_features]
        };
        if scale.contains(&0.0) {
            return Err("scaler contains zero scale".into());
        }
        Ok(Self {
            kind,
            n_features,
            center,
            scale,
            min,
            with_centering,
            with_scaling,
        })
    }

    /// Transform row-major raw metric values using log1p/clip, frozen scaler
    /// parameters, then the existing tanh mapping to [0, 1].
    pub fn transform_window(&self, values: &[f32], rows: usize) -> Result<Vec<f32>, String> {
        let expected = rows
            .checked_mul(self.n_features)
            .ok_or("window shape overflow")?;
        if rows == 0 || expected > MAX_WINDOW_VALUES || values.len() != expected {
            return Err("window shape does not match scaler".into());
        }
        let mut output = Vec::with_capacity(values.len());
        for (index, raw) in values.iter().enumerate() {
            if !raw.is_finite() {
                return Err("window contains non-finite value".into());
            }
            let feature = index % self.n_features;
            let value = f64::from((*raw).max(0.0)).ln_1p();
            let scaled = match self.kind {
                ScalerKind::Robust => {
                    let centered = if self.with_centering {
                        value - self.center[feature]
                    } else {
                        value
                    };
                    if self.with_scaling {
                        centered / self.scale[feature]
                    } else {
                        centered
                    }
                }
                ScalerKind::MinMax => value * self.scale[feature] + self.min[feature],
            };
            output.push((scaled / 3.0).tanh().mul_add(0.5, 0.5) as f32);
        }
        Ok(output)
    }
}

fn number_array(value: &Value, key: &str, length: usize) -> Result<Vec<f64>, String> {
    let values = value
        .get(key)
        .and_then(Value::as_array)
        .filter(|items| items.len() == length)
        .ok_or_else(|| format!("scaler {key} must contain {length} values"))?;
    values
        .iter()
        .map(|item| {
            item.as_f64()
                .filter(|number| number.is_finite())
                .ok_or_else(|| format!("scaler {key} contains invalid number"))
        })
        .collect()
}

/// Match Python's mean/std(ddof=0)/max/percentile(method=linear) feature order.
pub fn tabular_features(values: &[f32], rows: usize, columns: usize) -> Result<Vec<f32>, String> {
    let count = rows.checked_mul(columns).ok_or("window shape overflow")?;
    if rows == 0 || columns == 0 || count > MAX_WINDOW_VALUES || values.len() != count {
        return Err("window shape is invalid".into());
    }
    if values.iter().any(|value| !value.is_finite()) {
        return Err("window contains non-finite value".into());
    }
    let mut means = Vec::with_capacity(columns);
    let mut stds = Vec::with_capacity(columns);
    let mut maxima = Vec::with_capacity(columns);
    let mut p95s = Vec::with_capacity(columns);
    for col in 0..columns {
        let mut column: Vec<f64> = (0..rows)
            .map(|row| f64::from(values[row * columns + col]))
            .collect();
        let mean = column.iter().sum::<f64>() / rows as f64;
        let variance = column
            .iter()
            .map(|value| (value - mean).powi(2))
            .sum::<f64>()
            / rows as f64;
        column.sort_by(f64::total_cmp);
        let position = (rows - 1) as f64 * 0.95;
        let lower = position.floor() as usize;
        let upper = position.ceil() as usize;
        let p95 = column[lower] + (column[upper] - column[lower]) * (position - lower as f64);
        means.push(mean as f32);
        stds.push(variance.sqrt() as f32);
        maxima.push(column[rows - 1] as f32);
        p95s.push(p95 as f32);
    }
    means.extend(stds);
    means.extend(maxima);
    means.extend(p95s);
    Ok(means)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROBUST: &str = r#"{
        "format":"sysspectogram.scaler.json","version":1,"kind":"robust",
        "n_features":2,"center":[0.5,1.5],"scale":[2.0,1.0],
        "with_centering":true,"with_scaling":true
    }"#;

    #[test]
    fn robust_scaler_matches_python_window_golden() {
        let scaler = WindowScaler::from_json(ROBUST).unwrap();
        let result = scaler.transform_window(&[0.0, 1.0, 3.0, 7.0], 2).unwrap();
        let expected = [0.45842952, 0.3686758, 0.57332534, 0.5953903];
        for (actual, expected) in result.iter().zip(expected) {
            assert!((actual - expected).abs() < 1e-6);
        }
    }

    #[test]
    fn window_statistics_match_numpy_population_and_linear_p95_golden() {
        let features =
            tabular_features(&[0.45842952, 0.3686758, 0.57332534, 0.5953903], 2, 2).unwrap();
        let expected = [
            0.5158774, 0.48203307, 0.05744791, 0.11335726, 0.57332534, 0.5953903, 0.5675805,
            0.5840546,
        ];
        for (actual, expected) in features.iter().zip(expected) {
            assert!((actual - expected).abs() < 1e-6);
        }
    }

    #[test]
    fn rejects_nonfinite_values_and_wrong_window_shape() {
        let scaler = WindowScaler::from_json(ROBUST).unwrap();
        assert!(scaler
            .transform_window(&[0.0, f32::NAN, 3.0, 7.0], 2)
            .is_err());
        assert!(scaler.transform_window(&[0.0, 1.0, 3.0], 2).is_err());
        assert!(tabular_features(&[0.0, 1.0], 0, 2).is_err());
    }

    #[test]
    fn minmax_scaler_uses_frozen_scale_and_offset() {
        let scaler = WindowScaler::from_json(
            r#"{"format":"sysspectogram.scaler.json","version":1,"kind":"minmax","n_features":1,"scale":[0.5],"min":[-1.0],"feature_range":[0.0,1.0]}"#,
        )
        .unwrap();
        let actual = scaler.transform_window(&[3.0], 1).unwrap()[0];
        let expected = (((3.0_f64).ln_1p() * 0.5 - 1.0) / 3.0).tanh() * 0.5 + 0.5;
        assert!((f64::from(actual) - expected).abs() < 1e-6);
    }

    #[test]
    fn feature_order_must_match_model_metadata_exactly() {
        assert!(validate_feature_order(
            &["cpu".into(), "mem".into()],
            &["cpu".into(), "mem".into()]
        )
        .is_ok());
        assert!(validate_feature_order(
            &["mem".into(), "cpu".into()],
            &["cpu".into(), "mem".into()]
        )
        .is_err());
        assert!(validate_feature_order(&[], &[]).is_err());
    }
}
