use std::collections::VecDeque;
use std::time::SystemTime;

const MAX_FINISHED_TASKS: usize = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskKind {
    Sha256,
    GitCommand,
    ProcessRefresh,
    ProcessTermination,
    FileSecurityAnalysis,
    FileEncryption,
    FileDecryption,
}

impl TaskKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::GitCommand => "Git",
            Self::ProcessRefresh => "Rafraîchissement des processus",
            Self::ProcessTermination => "Arrêt de processus",
            Self::FileSecurityAnalysis => "Analyse de sécurité de fichier",
            Self::FileEncryption => "Chiffrement de fichier",
            Self::FileDecryption => "Déchiffrement de fichier",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskStatus {
    Running,
    Completed,
    Failed,
}

impl TaskStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Running => "En cours",
            Self::Completed => "Terminé",
            Self::Failed => "Échec",
        }
    }

    fn is_finished(self) -> bool {
        self != Self::Running
    }
}

#[derive(Clone)]
pub struct TaskRecord {
    pub id: u64,
    pub kind: TaskKind,
    pub description: String,
    pub status: TaskStatus,
    pub started_at: SystemTime,
    pub finished_at: Option<SystemTime>,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct TaskManager {
    next_id: u64,
    records: VecDeque<TaskRecord>,
}

impl TaskManager {
    pub fn start(&mut self, kind: TaskKind, description: String) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.records.push_back(TaskRecord {
            id,
            kind,
            description,
            status: TaskStatus::Running,
            started_at: SystemTime::now(),
            finished_at: None,
            error: None,
        });
        id
    }

    pub fn finish(&mut self, id: u64, result: Result<(), String>) -> Result<(), &'static str> {
        let Some(task) = self.records.iter_mut().find(|task| task.id == id) else {
            return Err("La tâche n’existe plus dans l’historique.");
        };
        if task.status != TaskStatus::Running {
            return Err("La tâche a déjà été terminée.");
        }

        match result {
            Ok(()) => task.status = TaskStatus::Completed,
            Err(error) => {
                task.status = TaskStatus::Failed;
                task.error = Some(error);
            }
        }
        task.finished_at = Some(SystemTime::now());
        self.trim_finished();
        Ok(())
    }

    pub fn records(&self) -> impl Iterator<Item = &TaskRecord> {
        self.records.iter().rev()
    }

    pub fn running_count(&self) -> usize {
        self.records
            .iter()
            .filter(|task| task.status == TaskStatus::Running)
            .count()
    }

    pub fn finished_count(&self) -> usize {
        self.records
            .iter()
            .filter(|task| task.status.is_finished())
            .count()
    }

    pub fn clear_finished(&mut self) {
        self.records
            .retain(|task| task.status == TaskStatus::Running);
    }

    fn trim_finished(&mut self) {
        while self.finished_count() > MAX_FINISHED_TASKS {
            let oldest_finished = self
                .records
                .iter()
                .position(|task| task.status.is_finished());
            if let Some(index) = oldest_finished {
                self.records.remove(index);
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_completion_and_failure_details() {
        let mut manager = TaskManager::default();
        let completed = manager.start(TaskKind::Sha256, "notes.txt".to_owned());
        let failed = manager.start(TaskKind::GitCommand, "git status".to_owned());

        manager
            .finish(completed, Ok(()))
            .expect("task should complete");
        manager
            .finish(failed, Err("permission denied".to_owned()))
            .expect("task failure should be recorded");

        let records: Vec<_> = manager.records().collect();
        assert_eq!(records[0].status, TaskStatus::Failed);
        assert_eq!(records[0].error.as_deref(), Some("permission denied"));
        assert!(records[0].finished_at.is_some());
        assert_eq!(records[1].status, TaskStatus::Completed);
        assert!(manager.finish(completed, Ok(())).is_err());
    }

    #[test]
    fn finished_history_is_bounded_without_dropping_running_tasks() {
        let mut manager = TaskManager::default();
        let running = manager.start(TaskKind::Sha256, "active.txt".to_owned());

        for index in 0..(MAX_FINISHED_TASKS + 5) {
            let id = manager.start(TaskKind::GitCommand, format!("git command {index}"));
            manager.finish(id, Ok(())).expect("task should complete");
        }

        assert_eq!(manager.finished_count(), MAX_FINISHED_TASKS);
        assert_eq!(manager.running_count(), 1);
        assert!(manager.records().any(|task| task.id == running));
    }

    #[test]
    fn clearing_history_keeps_running_tasks() {
        let mut manager = TaskManager::default();
        let running = manager.start(TaskKind::Sha256, "active.txt".to_owned());
        let finished = manager.start(TaskKind::GitCommand, "git status".to_owned());
        manager
            .finish(finished, Ok(()))
            .expect("task should complete");

        manager.clear_finished();

        let records: Vec<_> = manager.records().collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id, running);
        assert_eq!(records[0].status, TaskStatus::Running);
    }
}
