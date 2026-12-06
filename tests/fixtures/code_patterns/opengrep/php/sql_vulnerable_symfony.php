<?php
// Sample for sf-php-sql (Symfony, Doctrine): must be caught on the marked lines.

namespace App\Controller;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

class ReportController
{
    public function show(Request $request, Connection $db, EntityManagerInterface $em): Response
    {
        $status = $request->query->get('status');
        $rows = $db->executeQuery("SELECT * FROM orders WHERE status = '$status'"); // expect: sf-php-sql
        $one = $db->fetchAssociative('SELECT * FROM orders WHERE ref = ' . $request->get('ref')); // expect: sf-php-sql
        $q = $em->createQuery("SELECT u FROM App\Entity\User u WHERE u.name = '" . $request->request->get('name') . "'"); // expect: sf-php-sql
        return new Response((string) count($q->getResult()));
    }
}
