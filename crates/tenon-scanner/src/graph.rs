//! Lethal Trifecta capability graph: private data, untrusted input and a way
//! to send data out, all reachable by one agent.

use serde::Serialize;

use crate::tools::Class;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeKind {
    Tool,
    Server,
    Capability,
    Agent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Node {
    pub id: String,
    pub label: String,
    pub kind: NodeKind,
    pub file: Option<String>,
    pub line: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Graph {
    pub trifecta: bool,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

/// A tool or configured server taking part in the graph.
#[derive(Debug, Clone)]
pub struct Actor {
    pub name: String,
    pub kind: NodeKind,
    pub file: String,
    pub line: usize,
    /// Byte offset in `file`, where a finding should point.
    pub offset: usize,
    pub classes: Vec<Class>,
}

const PRIVATE: &str = "cap:private_data";
const UNTRUSTED: &str = "cap:untrusted_input";
const SINK: &str = "cap:external_sink";

fn legs(class: Class) -> Option<(&'static str, &'static str)> {
    match class {
        Class::PrivateData => Some((PRIVATE, "Private data")),
        Class::UntrustedInput => Some((UNTRUSTED, "Untrusted input")),
        Class::WriteRemote => Some((SINK, "Way out")),
        _ => None,
    }
}

/// Builds the graph, returning the actor that provides the way out when all
/// three legs are present.
pub fn build(actors: &[Actor]) -> (Graph, Option<&Actor>) {
    let mut graph = Graph::default();
    let edge = |from: &str, to: &str| Edge {
        from: from.to_string(),
        to: to.to_string(),
    };
    let node = |id: &str, label: &str, kind| Node {
        id: id.to_string(),
        label: label.to_string(),
        kind,
        file: None,
        line: None,
    };
    for actor in actors {
        let id = format!("{}:{}:{}", actor.file, actor.line, actor.name);
        if graph.nodes.iter().any(|n| n.id == id) {
            continue;
        }
        graph.nodes.push(Node {
            file: Some(actor.file.clone()),
            line: Some(actor.line),
            ..node(&id, &actor.name, actor.kind)
        });
        for (capability, label) in actor.classes.iter().filter_map(|&c| legs(c)) {
            if !graph.nodes.iter().any(|n| n.id == capability) {
                graph
                    .nodes
                    .push(node(capability, label, NodeKind::Capability));
            }
            graph.edges.push(edge(&id, capability));
        }
    }
    graph.trifecta = [PRIVATE, UNTRUSTED, SINK]
        .iter()
        .all(|c| graph.nodes.iter().any(|n| n.id == *c));
    if !graph.trifecta {
        return (graph, None);
    }
    graph.nodes.push(node("agent", "Agent", NodeKind::Agent));
    graph.edges.extend([
        edge(UNTRUSTED, "agent"),
        edge(PRIVATE, "agent"),
        edge("agent", SINK),
    ]);
    let way_out = actors
        .iter()
        .find(|a| a.classes.contains(&Class::WriteRemote));
    (graph, way_out)
}
