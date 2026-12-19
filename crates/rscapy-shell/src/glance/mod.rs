use crate::workspace::Workspace;

pub fn render(workspace: &Workspace) {
    println!();
    println!("=================== GLANCE ===================");
    println!("Commands:      {}", workspace.commands);
    println!("Errors:        {}", workspace.errors);
    println!("Variables:     {}", workspace.variables.len());
    println!("Memory:        {} bytes", workspace.total_bytes());
    println!("Memory limit:  {} bytes", Workspace::MAX_BYTES);
    println!();

    for (name, data) in &workspace.variables {
        println!("{name:<24} Bytes({})", data.len());
    }

    println!("==============================================");
    println!();
}
