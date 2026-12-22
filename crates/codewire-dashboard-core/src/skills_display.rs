//! Pure skill-selection formatting helpers shared by Connect adapters and
//! project.yaml import routes.

use codewire_project::{SkillSelection, SkillSource};
use codewire_proto::codewire::v1::{ProjectSkillSelection, ProjectSkillSource};

/// Formats `SkillSelection` entries for compact read-only display.
pub fn format_skills_display(skills: &[SkillSelection]) -> Vec<String> {
    skills
        .iter()
        .filter(|skill| skill.source == SkillSource::Repository)
        .map(|skill| {
            if skill.agents.is_empty() {
                skill.reference.clone()
            } else {
                format!("{} ({})", skill.reference, skill.agents.join(", "))
            }
        })
        .collect()
}

/// Formats proto `ProjectSkillSelection` entries for compact read-only display.
pub fn format_proto_skills_display(skills: &[ProjectSkillSelection]) -> Vec<String> {
    skills
        .iter()
        .filter(|skill| {
            skill.source
                == buffa::EnumValue::Known(ProjectSkillSource::PROJECT_SKILL_SOURCE_REPOSITORY)
        })
        .map(|skill| {
            if skill.agents.is_empty() {
                skill.reference.clone()
            } else {
                format!("{} ({})", skill.reference, skill.agents.join(", "))
            }
        })
        .collect()
}

/// Formats repository `SkillSelection` entries back into textarea lines.
pub fn format_skills_input_text(skills: &[SkillSelection]) -> String {
    skills
        .iter()
        .filter(|skill| skill.source == SkillSource::Repository)
        .map(|skill| {
            if skill.agents.is_empty() {
                skill.reference.clone()
            } else {
                format!("{} {}", skill.reference, skill.agents.join(","))
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}
