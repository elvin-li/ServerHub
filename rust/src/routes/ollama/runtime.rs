use super::mlx::{
    mlx_pair_control, models_root_dir, read_mlx_plist_model, MLX_BACKEND_LABEL,
};
use super::{ollama_bin, ollama_installed, valid_dir_name};
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::AppState;
use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelRuntimeKind {
    Ollama,
    MlxLm,
}

impl ModelRuntimeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ModelRuntimeKind::Ollama => "ollama",
            ModelRuntimeKind::MlxLm => "mlx-lm",
        }
    }
}

pub trait ModelRuntime: Send + Sync {
    fn kind(&self) -> ModelRuntimeKind;
    fn control_service<'a>(
        &'a self,
        state: &'a AppState,
        label: &'a str,
        action: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, ApiError>> + Send + 'a>>;
    fn delete_model<'a>(
        &'a self,
        state: &'a AppState,
        model: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, ApiError>> + Send + 'a>>;
}

pub struct OllamaRuntime;
pub struct MlxLmRuntime;

impl ModelRuntime for OllamaRuntime {
    fn kind(&self) -> ModelRuntimeKind {
        ModelRuntimeKind::Ollama
    }

    fn control_service<'a>(
        &'a self,
        state: &'a AppState,
        label: &'a str,
        action: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, ApiError>> + Send + 'a>> {
        Box::pin(async move {
            let eff = if label.is_empty() { "com.kiro.ollama" } else { label };
            state
                .workloads
                .launchd
                .run_action(eff, action)
                .await
                .map_err(|e| ApiError::with_detail("ollama.unavailable", e))
        })
    }

    fn delete_model<'a>(
        &'a self,
        _state: &'a AppState,
        model: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, ApiError>> + Send + 'a>> {
        Box::pin(async move {
            let bin = ollama_bin();
            let (rc, out, err) = run_cmd_raw(&bin, &["rm", model], 20).await;
            if rc != 0 {
                return Err(ApiError::with_detail(
                    "ollama.unavailable",
                    format!("{out}{err}").trim().to_string(),
                ));
            }
            Ok(format!("{out}{err}").trim().to_string())
        })
    }
}

impl ModelRuntime for MlxLmRuntime {
    fn kind(&self) -> ModelRuntimeKind {
        ModelRuntimeKind::MlxLm
    }

    fn control_service<'a>(
        &'a self,
        state: &'a AppState,
        _label: &'a str,
        action: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, ApiError>> + Send + 'a>> {
        Box::pin(async move {
            mlx_pair_control(state, action)
                .await
                .map_err(|e| ApiError::with_detail("ollama.unavailable", e))
        })
    }

    fn delete_model<'a>(
        &'a self,
        state: &'a AppState,
        model: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, ApiError>> + Send + 'a>> {
        Box::pin(async move {
            if !valid_dir_name(model) {
                return Err(ApiError::from_code("ollama.bad_model"));
            }
            let root = models_root_dir();
            let Ok(canon_root) = root.canonicalize() else {
                return Err(ApiError::from_code("ollama.bad_model"));
            };
            let Ok(canon_target) = root.join(model).canonicalize() else {
                return Err(ApiError::from_code("ollama.bad_model"));
            };
            if !canon_target.starts_with(&canon_root) || canon_target == canon_root {
                return Err(ApiError::from_code("ollama.bad_model"));
            }
            let plist_path = state.paths.agents_dir.join(format!("{MLX_BACKEND_LABEL}.plist"));
            let (active_name, _) = read_mlx_plist_model(&plist_path);
            let jobs = state.workloads.launchd.list_jobs(true).await;
            let running = jobs.get(MLX_BACKEND_LABEL).is_some_and(|j| j.running);
            if running && active_name.as_deref() == Some(model) {
                return Err(ApiError::with_detail(
                    "ollama.model_in_use",
                    "stop or switch active model first",
                ));
            }
            let target_rm = canon_target.clone();
            tokio::task::spawn_blocking(move || fs::remove_dir_all(&target_rm))
                .await
                .map_err(|e| ApiError::with_detail("ollama.unavailable", e.to_string()))?
                .map_err(|e| ApiError::with_detail("ollama.unavailable", e.to_string()))?;
            Ok(format!("removed {}", canon_target.display()))
        })
    }
}

pub fn detect_runtime(label: &str, agents_dir: &Path) -> ModelRuntimeKind {
    if label.starts_with("local.mlx-lm")
        || agents_dir.join(format!("{MLX_BACKEND_LABEL}.plist")).is_file()
        || (models_root_dir().is_dir() && !ollama_installed())
    {
        ModelRuntimeKind::MlxLm
    } else {
        ModelRuntimeKind::Ollama
    }
}

pub fn select_runtime(label: &str, agents_dir: &Path) -> Box<dyn ModelRuntime> {
    match detect_runtime(label, agents_dir) {
        ModelRuntimeKind::MlxLm => Box::new(MlxLmRuntime),
        ModelRuntimeKind::Ollama => Box::new(OllamaRuntime),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_runtime_identifies_mlx_label() {
        let dir = std::env::temp_dir().join(format!(
            "serverhub-ollama-rt-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(detect_runtime("local.mlx-lm", &dir), ModelRuntimeKind::MlxLm);
        std::fs::write(dir.join(format!("{MLX_BACKEND_LABEL}.plist")), b"").unwrap();
        assert_eq!(
            detect_runtime("custom.llm", &dir),
            ModelRuntimeKind::MlxLm
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
