//! A minimal server of Stress.Lookup: tonic.
use std::pin::Pin;

use tokio_stream::Stream;
use tonic::{Request, Response, Status, Streaming};

pub mod stress {
    tonic::include_proto!("stress");
}
use stress::stress_server::{Stress, StressServer};
use stress::{Address, Query, Req, Rsp};

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

struct Service {
    rows: Vec<Vec<String>>,
}

#[tonic::async_trait]
impl Stress for Service {
    type LookupStream = BoxStream<Address>;
    type EchoStream = BoxStream<Rsp>;

    async fn lookup(&self, req: Request<Query>) -> Result<Response<Self::LookupStream>, Status> {
        let q = req.into_inner();
        let found: Vec<Result<Address, Status>> = self
            .rows
            .iter()
            .filter(|r| {
                (q.first_name.is_empty() || q.first_name.eq_ignore_ascii_case(&r[0]))
                    && (q.last_name.is_empty() || q.last_name.eq_ignore_ascii_case(&r[1]))
            })
            .map(|r| {
                Ok(Address {
                    first_name: r[0].clone(),
                    last_name: r[1].clone(),
                    street: r[2].clone(),
                    city: r[3].clone(),
                    state: r[4].clone(),
                    zip: r[5].clone(),
                    phone: r[6].clone(),
                    ..Default::default()
                })
            })
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(found))))
    }

    // the other methods of the service are not served
    async fn noop(&self, _: Request<Req>) -> Result<Response<Rsp>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn spin(&self, _: Request<Req>) -> Result<Response<Rsp>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn delay(&self, _: Request<Req>) -> Result<Response<Rsp>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn echo(&self, _: Request<Streaming<Req>>) -> Result<Response<Self::EchoStream>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn collect(&self, _: Request<Streaming<Req>>) -> Result<Response<Rsp>, Status> {
        Err(Status::unimplemented(""))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        return Err("usage: min-server PORT BOOK".into());
    }
    let rows = std::fs::read_to_string(&args[2])?
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split('\t').map(String::from).collect::<Vec<_>>())
        .filter(|f| f.len() == 7)
        .collect();
    tonic::transport::Server::builder()
        .add_service(StressServer::new(Service { rows }))
        .serve(format!("127.0.0.1:{}", args[1]).parse()?)
        .await?;
    Ok(())
}
