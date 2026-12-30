//! CLI commands for creating, inspecting, verifying, and annotating workbench projects.

use crate::api::{
    FunctionLabel, FunctionPrototype, Project, ProjectBookmark, ProjectOptions, ProjectStore,
    PrototypeParameter, StructureDefinition, UserCrossReference, Workbench, WorkbenchReport,
};
use crate::cli::ProjectCommands;
use crate::commands::CommandExitError;
use serde_json::json;
use std::error::Error;
use std::path::Path;

pub fn run(action: ProjectCommands, json_output: bool) -> Result<(), Box<dyn Error>> {
    match action {
        ProjectCommands::Create {
            name,
            file,
            architecture,
            base_address,
            file_offset,
            length,
            endianness,
            slice_index,
            max_functions,
            max_blocks,
            max_instructions,
            entries,
            output,
        } => {
            let options = ProjectOptions {
                architecture,
                endianness,
                base_address,
                file_offset,
                length,
                slice_index,
                entry_points: entries,
                max_functions,
                max_blocks,
                max_instructions,
            };
            let mut project = Project::create_for_file(name, &file, options)?;
            ProjectStore::create(&output, &mut project)?;
            emit_project(&project, &output, json_output, "created");
            Ok(())
        }
        ProjectCommands::Relink {
            project: path,
            file,
        } => {
            let mut project = ProjectStore::load(&path)?;
            project.relink_target(&file)?;
            ProjectStore::save(&path, &mut project)?;
            emit_project(&project, &path, json_output, "relinked");
            Ok(())
        }
        ProjectCommands::AcceptTarget {
            project: path,
            file,
        } => {
            let mut project = ProjectStore::load(&path)?;
            project.accept_changed_target(&file)?;
            ProjectStore::save(&path, &mut project)?;
            emit_project(&project, &path, json_output, "target-updated");
            Ok(())
        }
        ProjectCommands::Show { project: path } => {
            let project = ProjectStore::load(&path)?;
            emit_project(&project, &path, json_output, "loaded");
            Ok(())
        }
        ProjectCommands::Verify { project: path } => {
            let project = ProjectStore::load(&path)?;
            let verification = project.verify_target()?;
            if json_output {
                println!(
                    "{}",
                    json!({
                        "schema_version": 1,
                        "command": "project.verify",
                        "project_id": project.id(),
                        "project": path.display().to_string(),
                        "target": verification.path,
                        "matches": verification.matches,
                        "expected_size_bytes": verification.expected_size_bytes,
                        "observed_size_bytes": verification.observed_size_bytes,
                        "expected_sha256": verification.expected_sha256,
                        "observed_sha256": verification.observed_sha256
                    })
                );
            } else {
                println!("Project: {}", project.name());
                println!("Target: {}", verification.path);
                println!(
                    "Fingerprint: {}",
                    if verification.matches {
                        "matches"
                    } else {
                        "MISMATCH"
                    }
                );
                println!("Expected SHA-256: {}", verification.expected_sha256);
                println!("Observed SHA-256: {}", verification.observed_sha256);
            }
            if verification.matches {
                Ok(())
            } else {
                Err(Box::new(CommandExitError::new(
                    "project target changed; relink or explicitly accept the new artifact before continuing",
                    3,
                )))
            }
        }
        ProjectCommands::Analyze { project: path } => {
            let mut project = ProjectStore::load(&path)?;
            let result = Workbench::default().analyze_project(&mut project)?;
            ProjectStore::save(&path, &mut project)?;
            if json_output {
                let analysis: serde_json::Value = serde_json::from_str(&result.to_json())?;
                println!(
                    "{}",
                    json!({
                        "schema_version": 1,
                        "command": "project.analyze",
                        "project_id": project.id(),
                        "project_revision": project.revision(),
                        "analysis": analysis
                    })
                );
            } else {
                println!(
                    "Project: {} (revision {})",
                    project.name(),
                    project.revision()
                );
                println!("Target: {}", project.artifact().path);
                println!("Analysis snapshot saved.");
                print!("{}", result.to_text());
            }
            Ok(())
        }
        ProjectCommands::PrototypeSet {
            project: path,
            address,
            calling_convention,
            return_type,
            parameters,
        } => {
            let mut project = ProjectStore::load(&path)?;
            let parameters = parameters
                .into_iter()
                .map(|parameter| {
                    let (name, type_name) = parameter.split_once(':').ok_or_else(|| {
                        format!("invalid parameter '{parameter}'; expected name:type")
                    })?;
                    Ok(PrototypeParameter {
                        name: name.to_string(),
                        type_name: type_name.to_string(),
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            project.upsert_prototype(FunctionPrototype {
                address,
                calling_convention,
                return_type,
                parameters,
            })?;
            ProjectStore::save(&path, &mut project)?;
            emit_annotation(&project, "prototype", "saved", json_output);
            Ok(())
        }
        ProjectCommands::PrototypeRemove {
            project: path,
            address,
        } => {
            let mut project = ProjectStore::load(&path)?;
            let removed = project.remove_prototype(address);
            ProjectStore::save(&path, &mut project)?;
            emit_annotation(
                &project,
                "prototype",
                if removed { "removed" } else { "not-found" },
                json_output,
            );
            Ok(())
        }
        ProjectCommands::StructureSet {
            project: path,
            definition,
        } => {
            let metadata = std::fs::metadata(&definition)?;
            if metadata.len() > 1024 * 1024 {
                return Err("structure definition JSON exceeds the 1 MiB input limit".into());
            }
            let bytes = std::fs::read(&definition)?;
            let structure: StructureDefinition = serde_json::from_slice(&bytes)?;
            let mut project = ProjectStore::load(&path)?;
            project.upsert_structure(structure)?;
            ProjectStore::save(&path, &mut project)?;
            emit_annotation(&project, "structure", "saved", json_output);
            Ok(())
        }
        ProjectCommands::StructureRemove {
            project: path,
            name,
        } => {
            let mut project = ProjectStore::load(&path)?;
            let removed = project.remove_structure(&name);
            ProjectStore::save(&path, &mut project)?;
            emit_annotation(
                &project,
                "structure",
                if removed { "removed" } else { "not-found" },
                json_output,
            );
            Ok(())
        }
        ProjectCommands::XrefAdd {
            project: path,
            from,
            to,
            kind,
            note,
        } => {
            let mut project = ProjectStore::load(&path)?;
            project.add_cross_reference(UserCrossReference {
                from,
                to,
                kind,
                note,
            })?;
            ProjectStore::save(&path, &mut project)?;
            emit_annotation(&project, "xref", "saved", json_output);
            Ok(())
        }
        ProjectCommands::XrefRemove {
            project: path,
            from,
            to,
            kind,
        } => {
            let mut project = ProjectStore::load(&path)?;
            let removed = project.remove_cross_reference(from, to, &kind);
            ProjectStore::save(&path, &mut project)?;
            emit_annotation(
                &project,
                "xref",
                if removed { "removed" } else { "not-found" },
                json_output,
            );
            Ok(())
        }
        ProjectCommands::Label {
            project: path,
            address,
            name,
            remove,
        } => {
            let mut project = ProjectStore::load(&path)?;
            let action = if remove {
                if project.remove_label(address) {
                    "removed"
                } else {
                    "not-found"
                }
            } else {
                project.upsert_label(FunctionLabel {
                    address,
                    name: name.expect("clap requires --name unless --remove is selected"),
                })?;
                "saved"
            };
            ProjectStore::save(&path, &mut project)?;
            emit_annotation(&project, "label", action, json_output);
            Ok(())
        }
        ProjectCommands::CommentAdd {
            project: path,
            location,
            file_offset,
            text,
        } => {
            let mut project = ProjectStore::load(&path)?;
            let (address, offset) = if file_offset {
                (None, Some(location))
            } else {
                (Some(location), None)
            };
            let id = project.add_comment(address, offset, text)?;
            ProjectStore::save(&path, &mut project)?;
            if json_output {
                println!(
                    "{}",
                    json!({
                        "schema_version": 1,
                        "command": "project.comment.add",
                        "project_id": project.id(),
                        "comment_id": id,
                        "project_revision": project.revision()
                    })
                );
            } else {
                println!(
                    "Saved comment {id} in project revision {}.",
                    project.revision()
                );
            }
            Ok(())
        }
        ProjectCommands::CommentRemove { project: path, id } => {
            let mut project = ProjectStore::load(&path)?;
            let removed = project.remove_comment(&id);
            ProjectStore::save(&path, &mut project)?;
            emit_annotation(
                &project,
                "comment",
                if removed { "removed" } else { "not-found" },
                json_output,
            );
            Ok(())
        }
        ProjectCommands::Bookmark {
            project: path,
            address,
            title,
            note,
            remove,
        } => {
            let mut project = ProjectStore::load(&path)?;
            let action = if remove {
                if project.remove_bookmark(address) {
                    "removed"
                } else {
                    "not-found"
                }
            } else {
                project.upsert_bookmark(ProjectBookmark {
                    address,
                    title: title.expect("clap requires --title unless --remove is selected"),
                    note,
                    created_at_ms: 0,
                })?;
                "saved"
            };
            ProjectStore::save(&path, &mut project)?;
            emit_annotation(&project, "bookmark", action, json_output);
            Ok(())
        }
    }
}

fn emit_project(project: &Project, path: &Path, json_output: bool, action: &str) {
    if json_output {
        println!(
            "{}",
            json!({
                "schema_version": 1,
                "command": "project",
                "action": action,
                "project_id": project.id(),
                "name": project.name(),
                "project_path": path.display().to_string(),
                "revision": project.revision(),
                "created_at_ms": project.created_at_ms(),
                "updated_at_ms": project.updated_at_ms(),
                "artifact": project.artifact(),
                "options": project.options(),
                "annotation_counts": {
                    "labels": project.annotations().labels.len(),
                    "comments": project.annotations().comments.len(),
                    "bookmarks": project.annotations().bookmarks.len(),
                    "prototypes": project.annotations().prototypes.len(),
                    "structures": project.annotations().structures.len(),
                    "cross_references": project.annotations().cross_references.len(),
                    "patch_history": project.annotations().patch_history.len()
                },
                "artifact_revisions": project.artifact_history().len(),
                "analysis_snapshot_current": project.analysis_is_current(),
                "decompilation_snapshot_current": project.decompilation_is_current(),
                "decompilation_snapshot": project.decompilation_snapshot(),
                "annotations": project.annotations(),
                "artifact_history": project.artifact_history(),
                "analysis_snapshot": project.analysis_snapshot()
            })
        );
    } else {
        println!("Project: {} ({})", project.name(), project.id());
        println!("Path: {}", path.display());
        println!("Revision: {}", project.revision());
        println!("Target: {}", project.artifact().path);
        println!("Size: {} bytes", project.artifact().size_bytes);
        println!("SHA-256: {}", project.artifact().sha256);
        println!(
            "Annotations: {} labels, {} comments, {} bookmarks, {} prototypes, {} structures, {} manual xrefs, {} patch records",
            project.annotations().labels.len(),
            project.annotations().comments.len(),
            project.annotations().bookmarks.len(),
            project.annotations().prototypes.len(),
            project.annotations().structures.len(),
            project.annotations().cross_references.len(),
            project.annotations().patch_history.len()
        );
        println!(
            "Current analysis snapshot: {}",
            project.analysis_is_current()
        );
        println!(
            "Current decompilation snapshot: {}",
            project.decompilation_is_current()
        );
    }
}

fn emit_annotation(project: &Project, kind: &str, action: &str, json_output: bool) {
    if json_output {
        println!(
            "{}",
            json!({
                "schema_version": 1,
                "command": format!("project.{kind}"),
                "action": action,
                "project_id": project.id(),
                "project_revision": project.revision()
            })
        );
    } else {
        println!("{kind} {action}; project revision {}.", project.revision());
    }
}
