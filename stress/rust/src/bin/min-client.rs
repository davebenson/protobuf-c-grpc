//! A minimal client of Stress.Lookup: one lookup, its records printed.
pub mod stress {
    tonic::include_proto!("stress");
}
use stress::stress_client::StressClient;
use stress::Query;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        return Err("usage: min-client PORT FIRST LAST".into());
    }
    let mut client = StressClient::connect(format!("http://127.0.0.1:{}", args[1])).await?;
    let query = Query {
        first_name: args[2].clone(),
        last_name: args[3].clone(),
        ..Default::default()
    };
    let mut stream = client.lookup(query).await?.into_inner();
    while let Some(a) = stream.message().await? {
        println!(
            "{} {}, {}, {} {} {}, {}",
            a.first_name, a.last_name, a.street, a.city, a.state, a.zip, a.phone
        );
    }
    Ok(())
}
